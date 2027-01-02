#Requires -Version 5.1
<#
.SYNOPSIS
    The guided install's engine: config validation, the step plan, events, state and resume, and the Community steps.

.DESCRIPTION
    setup\Install-SecurityInsight.ps1 is the entry point invardia.com's bootstrap calls. This file is what it runs:

      * Test-SIInstallConfig      the wizard's answers (config.json) checked against setup\install-parameters.json
      * Get-SIInstallStepPlan     the stable step ids, in order, for the Community or the Pro edition
      * New-SIInstallEvent        the event the reporter receives (installId, seq, step, state, at, durationMs,
                                  message, action, detail <= 8 KB), with secrets redacted
      * Invoke-SIGuidedInstall    preflight -> steps -> health check -> completed, with a resumable state file

    The steps are THIN. Each one calls the product's own, live-proven script (Initialize-SIInfra,
    Bootstrap-ContainerAppJob, Grant-SIIdentity, Grant-SISupportAccess, ...) and reports what it did. They never
    re-implement that work.

    EVERY external call goes through a seam ($ctx.Seams): Az (Azure over plain REST: a SecurityInsight REST function
    by name -- Get-SISetupAzureContext, Get-SIKeyVault, New-SIAzRoleAssignment, ... from setup\_shared\SI-SetupAzure.ps1
    and engine\_shared\SI-AzRest.ps1, and the Azure resources of setup\_shared\SI-SetupArm.ps1 -- container registry,
    Container Apps, Azure SQL; no PowerShell module and no az CLI, #521), Graph, Sql, Token, Script (a product script),
    ReadSecret, IsInteractive, Sleep, Now, Print. The defaults call the real thing; the offline tests pass fakes, so the
    whole flow runs with no Azure at all.

    SIGN-IN: the install signs the person in itself (Connect-SISetupAzure, through the Az seam): in Azure Cloud Shell
    with no prompt, on a workstation in the browser -- or, in an Invardia support shell, the support session's tokens.
    The az CLI is neither needed nor used (#521).

    The database and web app steps (the database server, its tables, templates and settings, the web app, the updater)
    live in SI-GuidedInstallData.ps1 and run in BOTH versions (owner 2026-10-18: the free version has the database and the
    web app; paid features are switched off by the licence). The paid steps (the licence, the v2.2 CMDB migration) live in
    SI-GuidedInstallPro.ps1, which only the Pro package carries. Without it a licence is refused in preflight.

    Windows PowerShell 5.1 and PowerShell 7 (Azure Cloud Shell is PowerShell 7 on Linux).
#>

# The default names and resource-group tags (framework 5.5).
. ([IO.Path]::Combine($PSScriptRoot, 'SI-SetupNaming.ps1'))
# Azure and Microsoft Graph over plain REST, and the setup sign-in (#305: no PowerShell modules).
. ([IO.Path]::Combine($PSScriptRoot, 'SI-SetupAzure.ps1'))
# #521: container registry, Container Apps and Azure SQL over ARM -- the install calls no az CLI
. ([IO.Path]::Combine($PSScriptRoot, 'SI-SetupArm.ps1'))
. ([IO.Path]::Combine($PSScriptRoot, 'SI-GraphRest.ps1'))
# the nightly schedule: the update at 23:00 and the pipeline at 23:30 in the local time of the install's Azure region (pure)
. ([IO.Path]::Combine($PSScriptRoot, 'SI-NightlySchedule.ps1'))
# setup and the automatic update never at the same time (the mark on the updater job)
$siMarkFile = [IO.Path]::Combine($PSScriptRoot, '..', '..', 'container', 'updater', '_shared', 'SI-UpdateChannel.ps1')
if (Test-Path -LiteralPath $siMarkFile) { . $siMarkFile }
# the security baseline for new installs (behind SI_SECURITY_BASELINE_NEW_INSTALL, default OFF)
. ([IO.Path]::Combine($PSScriptRoot, 'SI-SecurityBaseline.ps1'))
# #681 / #683: private networking and customer-managed keys -- OPTIONS (default off: the default install is unchanged)
. ([IO.Path]::Combine($PSScriptRoot, 'SI-PrivateNetwork.ps1'))
. ([IO.Path]::Combine($PSScriptRoot, 'SI-CustomerKeys.ps1'))
# framework INSTALL-1: a Pro install without a licence parks its jobs until the licence is assigned (engine/_shared, free)
. ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-AssignedLicence.ps1'))
# what the one who installs writes in the administrator's tables runs with the product's own triggers only (Get-SIAdminWriteSql)
. ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', 'pro-settings', 'SI-GrantProcedure.ps1'))
# #427: a failed step reaches Invardia's uplink (engine/_shared/SI-TelemetrySend.ps1). A missing or broken file only means no report.
try {
    $siInstallTelemetryLib = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-TelemetrySend.ps1')
    if (-not (Get-Command -Name Send-SITelemetryFailure -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $siInstallTelemetryLib)) { . $siInstallTelemetryLib }
} catch { }

# ---------------------------------------------------------------------------------------------------------------
# The steps: stable ids (the status page and support tickets refer to them) and customer-language titles.
# ---------------------------------------------------------------------------------------------------------------
$script:SIInstallStepTitles = [ordered]@{
    'preflight-signin'         = 'Check your Azure sign-in'
    'preflight-target'         = 'Check the tenant and subscription'
    'preflight-rights'         = 'Check your permissions'
    'preflight-providers'      = 'Check the Azure resource providers'
    'preflight-names'          = 'Check that the names are free'
    'preflight-region'         = 'Check that the region accepts every resource'
    'preflight-quota'          = 'Check the subscription''s quota in the region'
    'preflight-network'        = 'Check the private network: DNS zones, subnets, hub and outbound path'
    'preflight-sql-region'     = 'Check that the region accepts the database'
    'resource-group'           = 'Resource group'
    'private-network-subnets'  = 'Private network: the subnets in your virtual network'
    'workspace'                = 'Log Analytics workspace'
    'data-collection-endpoint' = 'Data collection endpoint'
    'storage'                  = 'Storage account'
    'private-network-data'     = 'Private network: the storage''s and the Key Vault''s private endpoints, and the DNS check'
    'key-vault'                = 'Key Vault and your keys'
    'licence'                  = 'SecurityInsight Pro licence'
    'private-network-registry' = 'Private network: the container registry, private from the start'
    'container-registry-image' = 'Container registry and image'
    'container-environment'    = 'Container Apps environment'
    'runtime-identity'         = 'SecurityInsight''s managed identity'
    'grants-resource-group'    = 'Access inside the resource group'
    'grants-outside-rg'        = 'Read access outside the resource group'
    'api-permissions'          = 'Read-only Microsoft Graph and Defender permissions'
    'container-jobs'           = 'Scheduled engine jobs'
    'pro-sql'                  = 'Database server'
    'pro-schema'               = 'Database tables'
    'pro-templates'            = 'Configuration templates'
    'pro-cmdb'                 = 'Your v2.2 CMDB in the Pro database'
    'pro-settings'             = 'Settings in the database'
    'web-app'                  = 'SecurityInsight web app'
    'updater-job'              = 'Updates from Invardia'
    'customer-managed-keys'    = 'Your own encryption key: database, storage and Log Analytics'
    'support-app-access'       = 'Invardia Support access'
    'db-job'                   = 'The database setup job (no person needs database admin rights)'
    'mail'                    = 'E-mail: the shared mailbox or your SMTP relay'
    'private-network'          = 'Private network: private endpoints, private DNS, public endpoints closed'
    'first-run'                = 'First run'
    'health-check'             = 'Health check'
    'completed'                = 'Installation complete'
    # #564: a terminating error OUTSIDE a step (after the last step's event) is still reported, under this id
    'installer'                = 'The installer'
    # framework INSTALL-HANDOFF: an event id only (how the install signed in), never a step of the plan
    'signin'                   = 'Sign-in'
}
# The paid steps: only in a Pro install (the licence step runs in both and says 'skipped' without one).
$script:SIInstallProStepIds = @('pro-cmdb')
# The database and web app steps (SI-GuidedInstallData.ps1): in EVERY install, both versions (owner 2026-10-18).
$script:SIInstallDataStepIds = @('preflight-sql-region', 'pro-sql', 'pro-schema', 'pro-templates', 'pro-settings', 'web-app', 'updater-job', 'db-job')
# #681 / #683: the steps of an OPTION are in the plan only when the install asks for the option (the answer that turns it
# on) -- an install without them runs exactly the steps it ran before.
$script:SIInstallOptionStepIds = [ordered]@{
    # INS-06 / framework installer rule 8: every prerequisite of the private network, read before the first resource
    'preflight-network'       = 'privateNetwork'
    'private-network-subnets' = 'privateNetwork'
    'private-network-data'    = 'privateNetwork'
    'private-network-registry' = 'privateNetwork'
    'private-network'         = 'privateNetwork'
    'customer-managed-keys'   = 'customerManagedKeys'
}
$script:SIInstallStates = @('started', 'ok', 'warning', 'failed', 'skipped', 'completed')
$script:SIInstallOutputKeys = @('subscriptionId', 'resourceGroup', 'keyVaultId', 'logAnalyticsWorkspaceId', 'securityWorkspaceId',
    'sqlServerId', 'hosting', 'runtimeIdentity', 'runtimeIdentityClientId', 'version', 'portalUrl')
# The engines of every install get a container job each -- the data sync (asset-datasync) too: it loads each complete Risk
# Analysis collection into the database the web app reads, in both versions (owner 2026-10-18; #678). Cross-engine
# correlation -- the CI build, asset-correlation -- and asset tagging (its own identity; it reports only until its writes are
# granted and switched on, #236) are in the Community edition too (owner 2026-10-27, #750 (1) and (2)). The Pro package adds
# the paid engines (SI-GuidedInstallPro.ps1).
$script:SIInstallCommunityEngines = @('endpoint', 'identity', 'azure', 'publicip', 'privilege-tier-classifier', 'risk-analysis', 'risk-analysis-detailed', 'asset-trend', 'asset-datasync', 'asset-correlation', 'asset-tagging')
# Parameters that are required whenever the wizard shows them (the parameter file marks only the always-required ones).
$script:SIInstallRequiredWhenShown = @('workspaceId', 'managementGroupId', 'openAiEndpoint', 'openAiDeployment', 'smtpServer', 'smtpFrom', 'vnetId', 'logAnalyticsClusterId')
# A config key that looks like a secret is refused by NAME, so a wizard bug can never carry a key into config.json.
$script:SIInstallSecretKeyPattern = '(?i)(secret|password|passwd|pwd|apikey|api_key|token|credential|connectionstring|sas)|key$'
$script:SIInstallDetailMaxBytes = 8192
# #564: the mail step's wait for Exchange (per action and for the scope check) -- short; the rest is deferred to Get Started
$script:SIInstallMailTimeoutSeconds = 60

$script:SIInstallRoleWrite = @('Owner', 'Contributor')
$script:SIInstallRoleRbac  = @('Owner', 'User Access Administrator', 'Role Based Access Control Administrator')
$script:SIInstallDirectoryAdminRoles = @{
    'e8611ab8-c189-46e8-94e1-60213ab1f814' = 'Privileged Role Administrator'
    '62e90394-69f5-4237-9190-012177145e10' = 'Global Administrator'
}
# ...and the roles that can consent to the web app's sign-in for the whole organisation (besides the two above)
$script:SIInstallConsentAdminRoles = @('9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', '158c047a-c907-4556-b7ef-446551a6b5f7')   # Application Administrator, Cloud Application Administrator
# The Microsoft Graph application permissions with which an APP (the install signed in as an app, #413) can grant app
# roles to SecurityInsight's identity: AppRoleAssignment.ReadWrite.All, RoleManagement.ReadWrite.Directory.
$script:SIInstallGraphGrantAppRoles = @('06b708a9-e830-4db3-a914-8e69da51d44f', '9e3f62cf-ca93-4989-b6ce-bf83c28f9fe8')

# ---------------------------------------------------------------------------------------------------------------
# Small pure helpers
# ---------------------------------------------------------------------------------------------------------------
function ConvertTo-SIInstallHashtable {
    <# PURE. ConvertFrom-Json gives PSCustomObjects (5.1 has no -AsHashtable); the engine works on hashtables. #>
    param([AllowNull()]$InputObject)
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}; foreach ($k in $InputObject.Keys) { $h[[string]$k] = ConvertTo-SIInstallHashtable $InputObject[$k] }; return $h
    }
    if ($InputObject -is [string]) { return $InputObject }
    if ($InputObject -is [System.Collections.IEnumerable]) { return , @($InputObject | ForEach-Object { ConvertTo-SIInstallHashtable $_ }) }
    # A JSON object -- also an EMPTY one ({} in a saved state file), which has no properties to detect it by.
    if ($InputObject -is [System.Management.Automation.PSCustomObject]) {
        $h = [ordered]@{}; foreach ($p in $InputObject.PSObject.Properties) { $h[$p.Name] = ConvertTo-SIInstallHashtable $p.Value }; return $h
    }
    $InputObject
}

function Get-SIInstallProp {
    <# PURE. A property or key of an object, or $null -- never throws on a missing one (Set-StrictMode safe). #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { return $Object[$Name] }; return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($p) { return $p.Value }
    $null
}

function Test-SIInstallSignedInAsApp {
    <# PURE. $true when the install's signed-in identity is NOT a person -- a service principal or a managed identity
       (#524: the Invardia Support app, through its support session's tokens). The sign-in step records the account type;
       none recorded = a person (the long-standing default). An app cannot sign in to the web app and has no /me. #>
    param([Parameter(Mandatory)]$Ctx)
    $t = [string]$Ctx.Facts['accountType']
    [bool]($t -and $t -ne 'User')
}

function Protect-SIInstallText {
    <#
        PURE. Redacts what must never leave the customer's shell: JWTs, Bearer tokens, client_secret=..., connection-
        string secrets (Password=, AccountKey=, SharedAccessKey=) and SAS signatures (sig=). Applied to every message,
        action and detail before an event is built -- a product script's error text can carry any of them.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $t = $Text
    $t = [regex]::Replace($t, 'eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*', '[redacted-jwt]')
    $t = [regex]::Replace($t, '(?i)\bbearer\s+[A-Za-z0-9\-\._~\+/=]+', 'Bearer [redacted]')
    $t = [regex]::Replace($t, '(?i)(client_secret\s*["'']?\s*[=:]\s*["'']?)[^&\s"'',;]+', '${1}[redacted]')
    $t = [regex]::Replace($t, '(?i)\b(password|pwd|accountkey|sharedaccesskey|sharedaccesssignature)\s*=\s*[^;"''\s]+', '${1}=[redacted]')
    $t = [regex]::Replace($t, '(?i)(\bsig=)[^&\s"'']+', '${1}[redacted]')
    $t = [regex]::Replace($t, '(?i)("?(?:api[-_]?key|x-api-key|ocp-apim-subscription-key)"?\s*[:=]\s*"?)[^"&\s,;]+', '${1}[redacted]')
    $t
}

function Protect-SIInstallValue {
    <# PURE. Protect-SIInstallText over every string inside a hashtable / array / object (for event detail). #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [string]) { return (Protect-SIInstallText $Value) }
    if ($Value -is [System.Collections.IDictionary]) {
        $h = [ordered]@{}; foreach ($k in $Value.Keys) { $h[[string]$k] = Protect-SIInstallValue $Value[$k] }; return $h
    }
    if ($Value -is [System.Collections.IEnumerable]) { return , @($Value | ForEach-Object { Protect-SIInstallValue $_ }) }
    if ($Value -is [ValueType]) { return $Value }
    if ($Value -is [psobject] -and @($Value.PSObject.Properties).Count) {
        $h = [ordered]@{}; foreach ($p in $Value.PSObject.Properties) { $h[$p.Name] = Protect-SIInstallValue $p.Value }; return $h
    }
    Protect-SIInstallText ([string]$Value)
}

function Limit-SIInstallDetail {
    <# PURE. Detail is capped at 8 KB (UTF-8, as JSON). Over the cap it becomes { truncated = $true; text = <the start> }. #>
    param([AllowNull()]$Detail, [int]$MaxBytes = $script:SIInstallDetailMaxBytes)
    if ($null -eq $Detail) { return $null }
    $json = ConvertTo-Json -InputObject $Detail -Depth 8 -Compress
    if ([Text.Encoding]::UTF8.GetByteCount($json) -le $MaxBytes) { return $Detail }
    $keep = [Math]::Min($json.Length, $MaxBytes - 200)
    while ($keep -gt 0) {
        $cut = [ordered]@{ truncated = $true; text = $json.Substring(0, $keep) }
        if ([Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $cut -Compress)) -le $MaxBytes) { return $cut }
        $keep = [int]($keep * 0.8)
    }
    [ordered]@{ truncated = $true; text = '' }
}

function New-SIInstallEvent {
    <#
        PURE. One event as the reporter receives it (GUIDED-INSTALL 4.3). Message, action and detail are redacted;
        detail is capped at 8 KB; message at 1,000 characters. 'completed' also carries the outputs.
    #>
    param(
        [Parameter(Mandatory)][string]$InstallId,
        [Parameter(Mandatory)][int]$Seq,
        [Parameter(Mandatory)][string]$StepId,
        [Parameter(Mandatory)][ValidateSet('started', 'ok', 'warning', 'failed', 'skipped', 'completed')][string]$State,
        [Parameter(Mandatory)][datetime]$At,
        [AllowNull()]$DurationMs,
        [AllowNull()][AllowEmptyString()][string]$Message,
        [AllowNull()]$Action,
        [AllowNull()]$Detail,
        [AllowNull()]$Outputs
    )
    $title = if ($script:SIInstallStepTitles.Contains($StepId)) { $script:SIInstallStepTitles[$StepId] } else { $StepId }
    $msg = Protect-SIInstallText ([string]$Message)
    if ($msg -and $msg.Length -gt 1000) { $msg = $msg.Substring(0, 997) + '...' }
    $act = $null
    if ($Action) {
        # (not $at: PowerShell names are case-insensitive, and -At is this function's [datetime] parameter)
        $actText = [string](Get-SIInstallProp $Action 'text'); $actCmd = [string](Get-SIInstallProp $Action 'command')
        $act = [ordered]@{ text = (Protect-SIInstallText $actText); command = $(if ($actCmd) { Protect-SIInstallText $actCmd } else { $null }) }
    }
    $ev = [ordered]@{
        installId  = $InstallId
        seq        = $Seq
        step       = [ordered]@{ id = $StepId; title = $title }
        state      = $State
        at         = $At.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        durationMs = $(if ($null -ne $DurationMs) { [long]$DurationMs } else { $null })
        message    = $msg
        action     = $act
        detail     = (Limit-SIInstallDetail (Protect-SIInstallValue $Detail))
    }
    if ($State -eq 'completed') { $ev['outputs'] = $Outputs }
    $ev
}

function Join-SIInstallMessageNote {
    <# PURE. 3.1.123: a step's message with its note (what to do) after it, within the 1,000 characters an event carries: a message too
       long is cut BEFORE the note, never the note. #>
    param([AllowEmptyString()][string]$Message = '', [Parameter(Mandatory)][string]$Note)
    $m = $Message.Trim(); $room = 1000 - $Note.Length - 1
    if ($m.Length -gt $room -and $room -gt 200) { $m = $m.Substring(0, $room - 3) + '...' }
    ($m + ' ' + $Note).Trim()
}

function New-SIInstallResult {
    <# PURE. What a step returns: ok | warning | skipped, a message, optionally an action and detail. #>
    param([ValidateSet('ok', 'warning', 'skipped')][string]$State = 'ok', [string]$Message = '', [AllowNull()]$Action, [AllowNull()]$Detail)
    [pscustomobject]@{ State = $State; Message = $Message; Action = $Action; Detail = $Detail }
}

function New-SIInstallFailure {
    <# PURE. A step's unworkable problem: throw this. It carries the message and the action for the customer. #>
    param([Parameter(Mandatory)][string]$Message, [string]$ActionText, [string]$Command, $Detail)
    $ex = New-Object System.Exception($Message)
    $ex.Data['SIInstallAction'] = $(if ($ActionText -or $Command) { [ordered]@{ text = $ActionText; command = $Command } } else { $null })
    $ex.Data['SIInstallDetail'] = $Detail
    $ex
}

function Get-SIInstallTail {
    <# PURE. The last lines of a script's output, for an event's detail (redacted later). #>
    param([AllowNull()][string[]]$Lines, [int]$Count = 40)
    $l = @($Lines | Where-Object { "$_".Trim() })
    if ($l.Count -le $Count) { return , $l }
    , @($l[($l.Count - $Count)..($l.Count - 1)])
}

# ---------------------------------------------------------------------------------------------------------------
# The parameter file and config.json
# ---------------------------------------------------------------------------------------------------------------
function Test-SIInstallValueType {
    <# PURE. $null when the value fits the parameter's type (and min / max / options); else the problem in words. #>
    param([Parameter(Mandatory)]$Param, [AllowNull()]$Value)
    $type = [string](Get-SIInstallProp $Param 'type')
    $guid = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    $email = '^[^@\s]+@[^@\s]+\.[^@\s]+$'
    switch ($type) {
        'guid'              { if ($Value -isnot [string] -or $Value -notmatch $guid) { return 'must be a GUID' } }
        'string'            { if ($Value -isnot [string]) { return 'must be text' } }
        # #240: the one secret config.json may carry (installKey, from Invardia's bundle). Never echoed in a message.
        'secret'            { if ($Value -isnot [string]) { return 'must be text' } }
        'enum'              {
            $opts = @(Get-SIInstallProp $Param 'options' | ForEach-Object { [string](Get-SIInstallProp $_ 'value') })
            if ($Value -isnot [string] -or $opts -notcontains $Value) { return ('must be one of: {0}' -f ($opts -join ', ')) }
        }
        'bool'              { if ($Value -isnot [bool]) { return 'must be true or false' } }
        'int'               {
            $isInt = ($Value -is [int] -or $Value -is [long] -or (($Value -is [double] -or $Value -is [decimal]) -and [Math]::Floor([double]$Value) -eq [double]$Value))
            if (-not $isInt) { return 'must be a whole number' }
            $min = Get-SIInstallProp $Param 'min'; $max = Get-SIInstallProp $Param 'max'
            if ($null -ne $min -and [double]$Value -lt [double]$min) { return ('must be at least {0}' -f $min) }
            if ($null -ne $max -and [double]$Value -gt [double]$max) { return ('must be at most {0}' -f $max) }
            # #417: an int may list its only allowed values (updateRing: 1, 2, 3)
            $choices = @(Get-SIInstallProp $Param 'choices' | Where-Object { $null -ne $_ } | ForEach-Object { [double]$_ })
            if ($choices.Count -and $choices -notcontains [double]$Value) { return ('must be one of: {0}' -f ($choices -join ', ')) }
        }
        'region'            { if ($Value -isnot [string] -or $Value -notmatch '^[a-z][a-z0-9]{2,40}$') { return 'must be an Azure region name, e.g. westeurope' } }
        'resourceGroupName' { if ($Value -isnot [string] -or $Value -notmatch '^[-\w\.\(\)]{1,90}$' -or $Value.EndsWith('.')) { return 'must be a valid resource group name (1-90 letters, digits, - _ . ( ), not ending in a dot)' } }
        'resourceId'        { if ($Value -isnot [string] -or $Value -notmatch '(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+/providers/[^/]+/[^/]+/[^/]+') { return 'must be an Azure resource id (/subscriptions/.../resourceGroups/.../providers/...)' } }
        'cidr'              { if ($Value -isnot [string] -or $Value -notmatch '^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$') { return 'must be an address range, e.g. 10.0.0.0/24' } }
        'email'             { if ($Value -isnot [string] -or $Value -notmatch $email) { return 'must be an e-mail address' } }
        'upnList'           {
            $items = @($Value)
            if (-not $items.Count) { return 'must name at least one address' }
            foreach ($i in $items) { if ($i -isnot [string] -or $i -notmatch $email) { return ('must be a list of e-mail addresses / user names ("{0}" is not one)' -f $i) } }
        }
        default             { return ("has a type this installer does not know ('{0}')" -f $type) }
    }
    $pattern = [string](Get-SIInstallProp $Param 'pattern')
    if ($pattern -and $Value -is [string] -and $Value -notmatch $pattern) { return ('does not have the expected form ({0})' -f $pattern) }
    $null
}

function Test-SIInstallShowIf {
    <# PURE. Is the parameter shown, given the answers? showIf = { key: value, ... } -- every pair must match; showIfSet =
       [ key, ... ] -- every key must hold an answer (#1095: the return route is asked only when a hub is named). #>
    param($Param, [System.Collections.IDictionary]$Values)
    foreach ($k in @(Get-SIInstallProp $Param 'showIfSet' | Where-Object { $_ })) {
        $sv = if ($Values -and $Values.Contains([string]$k)) { $Values[[string]$k] } else { $null }
        if ($null -eq $sv -or ($sv -is [string] -and [string]::IsNullOrWhiteSpace($sv))) { return $false }
    }
    $cond = Get-SIInstallProp $Param 'showIf'
    if ($null -eq $cond) { return $true }
    foreach ($p in (ConvertTo-SIInstallHashtable $cond).GetEnumerator()) {
        $v = if ($Values.Contains($p.Key)) { $Values[$p.Key] } else { $null }
        if ($p.Value -is [bool]) { if ([bool]$v -ne $p.Value) { return $false } }
        elseif ([string]$v -ne [string]$p.Value) { return $false }
    }
    $true
}

function Test-SIInstallConfig {
    <#
        PURE. The wizard's answers against the parameter file: types, required fields, patterns, min / max, options and
        showIf, plus installId. Returns Ok, Errors, Values (every shown parameter, defaults applied for the edition) and
        Explicit (the keys config.json set itself).
        A key the parameter file does not know is refused, and one that LOOKS like a secret is refused with its own
        message: secrets are never wizard answers.
    #>
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Spec, [ValidateSet('community', 'pro')][string]$Edition = 'community')
    $cfg = ConvertTo-SIInstallHashtable $Config
    if ($cfg -isnot [System.Collections.IDictionary]) { return [pscustomobject]@{ Ok = $false; Errors = @('config.json must be a JSON object'); Values = @{}; Explicit = @() } }
    $params = @(Get-SIInstallProp $Spec 'parameters')
    $known = @{}; foreach ($p in $params) { $known[[string](Get-SIInstallProp $p 'key')] = $p }
    $errors = New-Object System.Collections.Generic.List[string]
    # MAIL-1: the older bool 'mail' is still accepted (Invardia's wizard before mailMode): true = smtp, false = none.
    # mailMode, when given, wins; the old key is then dropped.
    if ($cfg.Contains('mail')) {
        $legacy = $cfg['mail']
        $cfg.Remove('mail')
        if (-not ($cfg.Contains('mailMode') -and "$($cfg['mailMode'])".Trim())) { $cfg['mailMode'] = $(if ($legacy -eq $true -or "$legacy" -match '^(?i)true|1$') { 'smtp' } else { 'none' }) }
    }

    # #479: an install from an ENROLLMENT KEY (Install-Invardia -EnrollmentKey). Invardia's bootstrap claimed the key ONCE
    # and hands over the claim's answers like any guided install; it adds the key itself (informational) and, for an MSP
    # managed tenant, the 'managing' block. The key is dropped here at once -- never validated as an answer, never stored,
    # logged or reported: the install never claims with it (the claim's installKey is in config.json). SecurityInsight
    # installs single tenants only: a managed-tenant enrollment is refused with its own message.
    $enrollment = $false
    if ($cfg.Contains('enrollmentKey')) {
        $enrollment = -not [string]::IsNullOrWhiteSpace([string]$cfg['enrollmentKey'])
        $cfg.Remove('enrollmentKey')
    }
    if ($cfg.Contains('managing')) {
        if ($null -ne $cfg['managing'] -and -not ($cfg['managing'] -is [string] -and [string]::IsNullOrWhiteSpace($cfg['managing']))) {
            $errors.Add('managing: this enrollment key is for a tenant managed by another company (MSP). SecurityInsight installs single tenants only -- ask Invardia for a single-tenant enrollment key.')
        }
        $cfg.Remove('managing')
    }

    $id = $cfg['installId']
    if (-not ($id -is [string]) -or $id -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') { $errors.Add('installId: required, 1-64 letters, digits, dot, dash or underscore') }
    foreach ($k in @($cfg.Keys)) {
        if ($k -eq 'installId' -or $known.ContainsKey($k)) { continue }
        if ($k -match $script:SIInstallSecretKeyPattern) { $errors.Add(("{0}: secrets are never part of config.json -- the installer asks for them in the shell, or they are added to the install's Key Vault afterwards. Remove it." -f $k)) }
        else { $errors.Add(("{0}: not a parameter of this SecurityInsight version" -f $k)) }
    }

    # Defaults first (edition-aware), then the answers; empty strings count as "not answered".
    $values = [ordered]@{}
    $explicit = New-Object System.Collections.Generic.List[string]
    foreach ($p in $params) {
        $key = [string](Get-SIInstallProp $p 'key')
        $byEd = Get-SIInstallProp $p 'defaultByEdition'
        $def = if ($byEd -and $null -ne (Get-SIInstallProp $byEd $Edition)) { Get-SIInstallProp $byEd $Edition } else { Get-SIInstallProp $p 'default' }
        $has = $cfg.Contains($key) -and $null -ne $cfg[$key] -and -not ($cfg[$key] -is [string] -and [string]::IsNullOrWhiteSpace($cfg[$key]))
        if ($has) { $values[$key] = $cfg[$key]; $explicit.Add($key) }
        elseif ($null -ne $def -and -not ($def -is [string] -and $def -eq '')) { $values[$key] = $def }
    }
    # Then what is shown, required, and well-formed. A hidden answer is dropped, never validated.
    foreach ($p in $params) {
        $key = [string](Get-SIInstallProp $p 'key')
        if (-not (Test-SIInstallShowIf -Param $p -Values $values)) { $values.Remove($key); continue }
        $required = [bool](Get-SIInstallProp $p 'required') -or ($script:SIInstallRequiredWhenShown -contains $key -and $null -ne (Get-SIInstallProp $p 'showIf'))
        # #866: a private install names its network (vnetId) OR gives SecurityInsight an address range to make its own (vnetAddressPrefix)
        if ($key -eq 'vnetId' -and $required -and "$($values['vnetAddressPrefix'])".Trim()) { $required = $false }
        if (-not $values.Contains($key)) { if ($required) { $errors.Add(("{0}: required" -f $key)) }; continue }
        $v = $values[$key]
        if ([string](Get-SIInstallProp $p 'type') -eq 'upnList' -and $v -is [string]) { $v = @($v -split '[,;\s]+' | Where-Object { $_ }); $values[$key] = $v }
        $why = Test-SIInstallValueType -Param $p -Value $v
        if ($why) { $errors.Add(("{0}: {1}" -f $key, $why)) }
    }
    [pscustomobject]@{ Ok = ($errors.Count -eq 0); Errors = $errors.ToArray(); Values = $values; Explicit = $explicit.ToArray(); InstallId = [string]$id; Enrollment = $enrollment }
}

# ---------------------------------------------------------------------------------------------------------------
# The plan, the names, the schedules
# ---------------------------------------------------------------------------------------------------------------
function Get-SIInstallChosenOptions {
    <# PURE. The options the answers turn on (#681 privateNetwork, #683 customerManagedKeys) -- none by default. #>
    param([System.Collections.IDictionary]$Values)
    @(@($script:SIInstallOptionStepIds.Values | Select-Object -Unique) | Where-Object { $Values -and $Values.Contains($_) -and [bool]$Values[$_] })
}

function Get-SIInstallStepPlan {
    <# PURE. The step ids, in order. The paid steps appear only for the Pro edition; the database and web app steps in both;
       the steps of an option only when it is in -Options (Get-SIInstallChosenOptions). #>
    param([ValidateSet('community', 'pro')][string]$Edition = 'community', [switch]$PreflightOnly, [string[]]$Options = @())
    # 'installer' (#564: a terminating error outside a step) and 'signin' (INSTALL-HANDOFF) are event ids only, never steps
    $ids = @($script:SIInstallStepTitles.Keys | Where-Object { $_ -notin 'installer', 'signin' -and ($Edition -eq 'pro' -or $script:SIInstallProStepIds -notcontains $_) })
    $ids = @($ids | Where-Object { -not $script:SIInstallOptionStepIds.Contains($_) -or @($Options) -contains $script:SIInstallOptionStepIds[$_] })
    if ($PreflightOnly) { $ids = @($ids | Where-Object { $_ -like 'preflight-*' }) }
    foreach ($id in $ids) {
        [pscustomobject]@{ Id = $id; Title = $script:SIInstallStepTitles[$id]; Preflight = ($id -like 'preflight-*') }
    }
}

# The steps that put THIS release's code into Azure: the engine image and jobs, the database tables, the templates, the web
# app and the updater. A resume that downloaded a different release than the run that completed them runs them again.
$script:SIInstallCodeStepIds = @('container-registry-image', 'container-jobs', 'pro-schema', 'pro-templates', 'web-app', 'updater-job')

function Get-SIInstallResumeRedoSteps {
    <#
        PURE. Of the steps an earlier run completed, the ones a resume must run again because that run installed a
        DIFFERENT release (its saved build commit differs from this one; the version only when neither side has a commit).
        Live 2026-10-07 (customer I, Pro): the install was resumed with 3.0.0.202610070203 (c7c7486) after earlier runs with an
        older release; the image and engine-job steps said "Done in an earlier run", so the first pipeline run ran the
        OLDER engines (ce14ce1) -- without the fix for the lost quotes in SI_CFG_SI_Sinks_* ("[LA,Excel]" -> 0/0 sinks),
        no profile reached Log Analytics and asset-correlation failed the run ("every profile table was empty or absent").
    #>
    param([AllowNull()]$Prior, [string]$Version = '', [string]$Commit = '', [AllowEmptyCollection()][string[]]$Completed = @())
    if ($null -eq $Prior) { return @() }
    $pb = $Prior['build']
    $pCommit = if ($pb -is [System.Collections.IDictionary]) { [string]$pb['commit'] } else { '' }
    $pVersion = [string]$Prior['version']
    # A commit on one side only cannot prove the same release: the code steps run again (each is safe to repeat).
    $same = if ($pCommit -or $Commit) { $pCommit.Substring(0, [Math]::Min(7, $pCommit.Length)) -eq $Commit.Substring(0, [Math]::Min(7, $Commit.Length)) }
            else { $pVersion -eq $Version }
    if ($same) { return @() }
    return @($script:SIInstallCodeStepIds | Where-Object { @($Completed) -contains $_ })
}

function Get-SIInstallNames {
    <#
        PURE. The names of what the install creates. A resource group following the pattern (rg-si-<ring>-<edition>-<hosting>)
        names everything inside it the same way; any other resource group gets the default names for the edition. The
        workspace is the wizard's answer when it gave one, or the existing workspace's.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Values, [string[]]$Explicit = @(), [ValidateSet('community', 'pro')][string]$Edition = 'community',
          # framework section 5.5: the install id <t> is made from (Get-SISetupNamingInstallId); '' = SecurityInsight's default id
          [string]$InstallId = '')
    $rg = [string]$Values['resourceGroup']
    # An EXISTING install keeps the names it has (Resolve-SIInstallExistingNames, run by preflight-names before anything is
    # checked or created; Resolve-SIInstallDefaultResourceGroup for its resource group).
    $sub = [string]$Values['subscriptionId']
    # CR5 (#655 step 2) + framework section 5.5 (OPEN-30): the NEW-install names with SI_Setup_NewInstallNames on (ON by default)
    $new = Test-SISetupNewInstallNames -Values $Values
    # a resource group in the EARLIER pattern (rg-si-<ring>-<edition>-<hosting>: every existing install's default, or chosen)
    # names everything inside it the earlier way -- the subscription's suffix on the globally unique names, as before
    $n = Get-SISetupNamesFromResourceGroup -ResourceGroupName $rg -SubscriptionId $sub -NewNames:$new
    if (-not $n) {
        if ($new) {
            # framework section 5.5: rg-si / cae-si / log-si / dce-si / vnet-si, and <t> from the install id on sql / kv / st / acr
            $nid = Get-SISetupNamingInstallId -InstallId $InstallId -TenantId ([string]$Values['tenantId']) -SubscriptionId $sub -ResourceGroup $rg
            $n = Get-SISetupInstallNames -Edition $Edition -InstallToken (Get-SISetupInstallToken -InstallId $nid) -ResourceGroup $rg
            $n.NamingInstallId = $nid
        } else { $n = Get-SISetupResourceNames -Ring 'prod' -Edition $Edition -Hosting 'ca' -SubscriptionId $sub; $n.ResourceGroup = $rg }
    }
    $n.WorkspaceResourceGroup = $rg
    if ([string]$Values['workspaceMode'] -eq 'existing' -and $Values['workspaceId']) {
        $parts = ([string]$Values['workspaceId']).Trim('/') -split '/'
        $n.Workspace = $parts[-1]; $n.WorkspaceResourceGroup = $parts[3]
    } elseif ($Explicit -contains 'workspaceName' -and $Values['workspaceName']) { $n.Workspace = [string]$Values['workspaceName'] }
    $n
}

function Get-SIInstallEarlierDefaultResourceGroup {
    <# PURE. The resource group earlier releases gave a guided install by default (rg-si-prod-<edition>-ca). #>
    param([ValidateSet('community', 'pro')][string]$Edition = 'community')
    'rg-si-prod-{0}-ca' -f $Edition
}

function Resolve-SIInstallDefaultResourceGroup {
    <#
        PURE. Framework section 5.5 (OPEN-30) -- the new default resource group rg-si is for NEW installs only. Which resource group
        this run uses when the customer did NOT name one (-Explicit has no 'resourceGroup'):
          * the setting SI_Setup_NewInstallNames off                    -> the earlier default rg-si-prod-<edition>-ca
          * an earlier run of THIS install recorded its group           -> that group (state facts.names.ResourceGroup)
          * an earlier run of THIS install made by an older release     -> the earlier default (its state has names or a
            (state with names or a completed resource-group step,          created group, but no recorded group: it ran
             no recorded group)                                            with the earlier default) -- a resume never moves
          * otherwise (a new install)                                   -> the answer as it is (rg-si)
        A group the customer named always wins. -Prior: the install's state file (Read-SIInstallState), $null when none.
        Returns @{ ResourceGroup; Source = explicit | setting-off | recorded | earlier-run | new }.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Values, [string[]]$Explicit = @(),
          [ValidateSet('community', 'pro')][string]$Edition = 'community', [AllowNull()]$Prior)
    $cur = [string]$Values['resourceGroup']
    if (@($Explicit) -contains 'resourceGroup') { return @{ ResourceGroup = $cur; Source = 'explicit' } }
    $old = Get-SIInstallEarlierDefaultResourceGroup -Edition $Edition
    if (-not (Test-SISetupNewInstallNames -Values $Values)) { return @{ ResourceGroup = $old; Source = 'setting-off' } }
    if ($Prior) {
        $facts = Get-SIInstallProp $Prior 'facts'
        $names = Get-SIInstallProp $facts 'names'
        $rec = [string](Get-SIInstallProp $names 'ResourceGroup')
        if (-not $rec.Trim()) { $rec = [string](Get-SIInstallProp $Prior 'resourceGroup') }   # a run that stopped before the names: the group is still known
        if ($rec.Trim()) { return @{ ResourceGroup = $rec.Trim(); Source = 'recorded' } }
        if ($names -or @(Get-SIInstallProp $Prior 'completed') -contains 'resource-group') { return @{ ResourceGroup = $old; Source = 'earlier-run' } }
    }
    @{ ResourceGroup = $cur; Source = 'new' }
}

function Get-SIInstallGroupState {
    <# Review round 2 (item 1): one read of a resource group -> @{ State = exists | missing | unknown; Group; Error }. Only a PLAIN
       not-found is 'missing' (Test-SISetupNotFoundError); a 403, a 5xx / 429 after the retries, a network error = 'unknown'. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Name)
    try {
        $g = Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIAzResourceGroup' -Arguments ([ordered]@{ Name = $Name; ErrorAction = 'Stop' })
        if ($g) { return [pscustomobject]@{ State = 'exists'; Group = $g; Error = '' } }
        return [pscustomobject]@{ State = 'missing'; Group = $null; Error = '' }
    } catch {
        if (Test-SISetupNotFoundError -Text "$($_.Exception.Message)" -ErrorId "$($_.FullyQualifiedErrorId)") { return [pscustomobject]@{ State = 'missing'; Group = $null; Error = '' } }
        return [pscustomobject]@{ State = 'unknown'; Group = $null; Error = (Protect-SIInstallText "$($_.Exception.Message)") }
    }
}

function Resolve-SIInstallEarlierDefaultGroup {
    <#
        Framework section 5.5: an EXISTING install the new default would miss. When the run uses the new default group (rg-si, not
        from this install's state) and that group does not exist, but the EARLIER default group (rg-si-prod-<edition>-ca) does
        and holds SecurityInsight (any of its components or globally unique names, earlier names), that is this tenant's
        install: the run continues in it under its earlier names (Get-SIInstallNames again) -- never a second install next to
        it. Reads only; one line says it. Returns the earlier group's name when it switched, else $null.
    #>
    param([Parameter(Mandatory)]$Ctx)
    if ([string]$Ctx.ResourceGroupSource -notin @('new')) { return $null }
    $n = $Ctx.Names
    if ([string]$n.ResourceGroup -cne 'rg-si') { return $null }
    $old = Get-SIInstallEarlierDefaultResourceGroup -Edition $Ctx.Edition
    $sub = [string]$Ctx.Values['subscriptionId']
    # review round 2 (item 1): only a PLAIN not-found means a group is missing; a read that fails otherwise (403, 5xx / 429
    # after the retries) is UNKNOWN, and a failed listing is never read as "holds nothing of SecurityInsight" -- setup stops
    # in plain words instead of starting a second install beside one it could not see
    $unknown = {
        param([string]$Rg, [string]$Why)
        throw (New-SIInstallFailure -Message ('The resource group {0} could not be read ({1}), so setup cannot tell whether SecurityInsight is already installed there. Nothing was created.' -f $Rg, $Why) `
            -ActionText ('Give the account that runs the install Reader (or Contributor) on the subscription, or on the resource group {0}, then run the install command again:' -f $Rg) -Command $Ctx.ResumeCommand)
    }
    $gNew = Get-SIInstallGroupState -Ctx $Ctx -Name ([string]$n.ResourceGroup)
    if ($gNew.State -eq 'unknown') { & $unknown ([string]$n.ResourceGroup) $gNew.Error }
    if ($gNew.State -eq 'exists') { return $null }
    $gOld = Get-SIInstallGroupState -Ctx $Ctx -Name $old
    if ($gOld.State -eq 'unknown') { & $unknown $old $gOld.Error }
    if ($gOld.State -eq 'missing') { return $null }
    $inRg = @()
    try { $inRg = @(Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIArmResource' -Arguments ([ordered]@{ ResourceGroupName = $old; SubscriptionId = $sub; ErrorAction = 'Stop' }) | Where-Object { $_ }) }
    catch { & $unknown $old ("its resources could not be listed: {0}" -f (Protect-SIInstallText "$($_.Exception.Message)")) }
    $legacy = Get-SISetupNamesFromResourceGroup -ResourceGroupName $old
    $ours = Test-SIInstallHasTodayComponents -InRg $inRg -Legacy $legacy
    if (-not $ours) {
        foreach ($k in $script:SIInstallGlobalNameTypes.Keys) {
            $type = $script:SIInstallGlobalNameTypes[$k]
            if (@($inRg | Where-Object { ([string](Get-SIInstallProp $_ 'ResourceType') -eq $type -or [string](Get-SIInstallProp $_ 'Type') -eq $type) -and [string](Get-SIInstallProp $_ 'Name') -match $script:SIInstallGlobalNamePrefixes[$k] }).Count) { $ours = $true; break }
        }
    }
    if (-not $ours) { return $null }
    $Ctx.Values['resourceGroup'] = $old
    $Ctx.ResourceGroupSource = 'existing'
    $Ctx.Names = Get-SIInstallNames -Values $Ctx.Values -Explicit @($Ctx.Explicit) -Edition $Ctx.Edition -InstallId ([string]$Ctx.InstallId)
    $old
}

function Test-SIInstallGroupIsOurs {
    <# PURE. Does the group carry SecurityInsight's own group tags (product 'si', or purpose 'SecurityInsight')? A group tagged by
       anything else never counts. (DATA-SI3-030: the 'edition' tag is a label and is never read.) #>
    param([AllowNull()]$Group)
    $tags = Get-SIInstallProp $Group 'Tags'
    if ($null -eq $tags) { return $false }
    $prod = "$(Get-SIInstallProp $tags 'product')".Trim().ToLowerInvariant()
    $purp = "$(Get-SIInstallProp $tags 'purpose')".Trim().ToLowerInvariant()
    [bool]($prod -eq 'si' -or $purp -eq 'securityinsight')
}

function Get-SIInstallGroupEdition {
    <#
        PURE. Which SecurityInsight edition a resource group already holds, or $null (empty, not SecurityInsight's, or unknown) --
        for the one line a run says, never a decision (DATA-SI3-030: the install's edition is its RECORD, cfg.InstallState
        'Edition'; a resource group tag is never read for it). -InRg: its resources (Name + ResourceType / Type): the edition in
        the earlier names of SecurityInsight's resources in it (sql-si-prod-community-ca-..., cae-si-r1-pro-ca,
        stsiprodcommunityca01, ...). One edition only; both seen = unknown ($null), never a stop on a guess. -Group: accepted.
    #>
    param([AllowNull()]$Group, [AllowNull()][AllowEmptyCollection()][object[]]$InRg = @())
    $seen = @{}
    foreach ($r in @($InRg | Where-Object { $_ })) {
        $nm = "$(Get-SIInstallProp $r 'Name')".ToLowerInvariant()
        if ($nm -notmatch '^(rg|log|dce|cae|sql|kv|st|acr|id|ca|caj)-?si') { continue }
        if ($nm -match '(r0|r1|r2|prod)-?(community|pro)-?(ca|vm)') { $seen[$Matches[2]] = $true }
    }
    if ($seen.Count -eq 1) { return [string]@($seen.Keys)[0] }
    $null
}

function Assert-SIInstallGroupEdition {
    <#
        Framework section 5.5 + PRO-COMMUNITY-SAME (Invardia C2, 2026-11-11): ONE install per resource group, and the edition
        never decides it. A group that already holds SecurityInsight holds THIS install: the run goes on with that install's
        names (Resolve-SIInstallExistingNames, next in preflight-names) -- a re-run, or the same install changing edition
        (Community -> Pro when a licence is given). A second install never gets made beside it: it would take the existing
        install's names. What the group holds is said in one line when its edition differs; nothing ever stops on the edition.
        Returns the edition the group holds ($null when empty / not SecurityInsight's / unreadable). Reads only.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $sub = [string]$Ctx.Values['subscriptionId']
    $rg = [string]$n.ResourceGroup
    try {
        $g = Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIAzResourceGroup' -Arguments ([ordered]@{ Name = $rg; ErrorAction = 'SilentlyContinue' })
        if (-not $g) { return }
        $inRg = @(Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIArmResource' -Arguments ([ordered]@{ ResourceGroupName = $rg; SubscriptionId = $sub; ErrorAction = 'SilentlyContinue' }) | Where-Object { $_ })
        $have = Get-SIInstallGroupEdition -Group $null -InRg $inRg
    } catch { return $null }
    if (-not $have -or $have -eq [string]$Ctx.Edition) { return $have }
    $label = @{ community = 'Community'; pro = 'Pro' }
    try { Write-SIInstallConsole -Ctx $Ctx -Text ('      {0} holds this SecurityInsight install ({1}); this run continues it as {2}.' -f $rg, $label[$have], $label[[string]$Ctx.Edition]) -Color 'Yellow' } catch { }
    $have
}

$script:SIInstallGlobalNameTypes = $script:SISetupGlobalNameTypes
$script:SIInstallGlobalNamePrefixes = $script:SISetupGlobalNamePrefixes
# framework section 5.5: the names inside the group the new install names changed (kept for an existing install, recorded per run)
$script:SIInstallGroupNameTypes = [ordered]@{
    Workspace    = 'Microsoft.OperationalInsights/workspaces'
    Dce          = 'Microsoft.Insights/dataCollectionEndpoints'
    ContainerEnv = 'Microsoft.App/managedEnvironments'
}
$script:SIInstallGroupNamePrefixes = @{ Workspace = '^log-si'; Dce = '^dce-si'; ContainerEnv = '^cae-si' }

function Select-SIInstallExistingName {
    <# PURE. Select-SISetupExistingName (setup\_shared\SI-SetupNaming.ps1) with one older name; two or more candidates
       that no rule tells apart: stops in plain words (framework 12.11d) -- never a new name beside them. #>
    param([AllowEmptyCollection()][string[]]$Existing = @(), [string]$Wanted, [string]$Legacy, [string]$Prefix = '^$', [string]$Kind = '', [string]$ResourceGroup = '')
    Select-SISetupExistingName -Existing $Existing -Wanted $Wanted -Legacy @($Legacy) -Prefix $Prefix -Kind $Kind -ResourceGroup $ResourceGroup
}

function Resolve-SIInstallExistingNames {
    <#
        An EXISTING install keeps its names (live 2026-10-07: the subscription suffix must never rename a customer's install, ring 1, ...).
        For each globally unique name: the name an earlier run of THIS install recorded (state facts.names), else the
        resource of that kind already in the install's resource group (Select-SIInstallExistingName), else the new
        suffixed name. The result is recorded in facts.names, so a resume uses the same names even before the group exists.
        GLOBAL-NAME-TOKEN-1 (framework, Invardia 2026-12-04 from PIM's review): a read of the existing resources that FAILS
        STOPS the install with the error -- it is never taken as "a new install" (that could make a second 12-hex set next to an
        install of an earlier release with 6-hex names). Only a CONFIRMED not-found (the group does not exist: 404) or a group
        that answered (empty or not) decides the names.
        CR5 (#655 step 2) -- the COMPONENT names (web app, MCP server, updater job, their identities, asset tagging's
        identity, the engine's identity) and the sign-in app's display name: the names an earlier run recorded (facts.names);
        else, when the group holds a component under a name only the NEW scheme has (3.1.115: the install command run again on an
        install made with the new names), each component keeps the name it has there, and the others get the new names;
        else, when the resource group holds ANY of today's components (an existing install), TODAY's names for all of them
        and today's display name -- an existing install is never renamed, never half-renamed, and never gets a second
        identity or web app next to its own; else, when the group exists but could not be read, today's names too (an
        install setup could not see is treated as existing); else the names of the names table (the CR5 names with
        SI_Setup_NewInstallNames on, today's otherwise). With the setting off both are the same: nothing changes.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names; $sub = [string]$Ctx.Values['subscriptionId']
    $recorded = $Ctx.Facts['names']
    # review round 1 (MEDIUM 3): the names an earlier run recorded belong to the resource group it recorded. A run in ANOTHER
    # group (the customer chose another name, e.g. after a taken name) starts from that group's own names -- so "choose another
    # resource group name" is true; the earlier group's names are never carried into it.
    # Review round 2 (item 7): only the GROUP-scoped names are dropped; the tenant-level names (the sign-in app's display name,
    # the SQL admin group) are the install's in every group and are kept.
    $recRg = [string](Get-SIInstallProp $recorded 'ResourceGroup')
    if ($recRg.Trim() -and $recRg.Trim() -ine [string]$n.ResourceGroup) {
        $keepTenant = [ordered]@{}
        foreach ($tk in 'WebAppDisplayName', 'SqlAdminGroupDisplayName', 'SqlAdminGroupName', 'SpnDisplayName') { $tv = [string](Get-SIInstallProp $recorded $tk); if ($tv) { $keepTenant[$tk] = $tv } }
        $recorded = $keepTenant
    }
    $legacy = Get-SISetupNamesFromResourceGroup -ResourceGroupName $n.ResourceGroup
    if (-not $legacy) { $legacy = Get-SISetupResourceNames -Ring 'prod' -Edition $Ctx.Edition -Hosting 'ca' }
    $inRg = $null; $readFailed = $false; $rgSeen = $false; $rgUnknown = $false; $rgObj = $null; $rgUnknownWhy = ''
    # the resource group's resources, read once (dot-sourced: sets $inRg / $readFailed / $rgSeen / $rgUnknown / $rgObj here)
    $list = {
        if ($null -ne $inRg) { return }
        $inRg = @(); $rgObj = $null
        try {
            # a new install's group does not exist yet: nothing to keep. Review round 2 (item 1): only a PLAIN not-found is
            # "missing" -- a 403 / 5xx / 429 on the group itself is UNKNOWN (never read as missing)
            $gs = Get-SIInstallGroupState -Ctx $Ctx -Name ([string]$n.ResourceGroup)
            if ($gs.State -eq 'unknown') { $rgUnknown = $true; $rgUnknownWhy = [string]$gs.Error }
            $rgObj = $gs.Group
            if ($rgObj) {
                $rgSeen = $true
                # GLOBAL-NAME-TOKEN-1 (3.1.82 review): the list call's OWN status -- any error STOPS it (ErrorAction Stop) and is
                # caught below as a failed read; never inferred from $global:Error (another part's error, or one cleared)
                $inRg = @(Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIArmResource' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; SubscriptionId = $sub; ErrorAction = 'Stop' }) | Where-Object { $_ })
            }
        } catch {
            # GLOBAL-NAME-TOKEN-1: a read that THREW is unknown -- never "no group" (the stop below names the error)
            $inRg = @()
            if ($rgObj) { $readFailed = $true; $rgUnknownWhy = (((("$($_.Exception.Message)") -split "`n")[0]).Trim()) } else { $rgUnknown = $true; $rgUnknownWhy = ((("$($_.Exception.Message)") -split "`n")[0]).Trim() }
        }
    }
    $kept = @()
    # framework 12.11d GLOBAL-NAME-TOKEN-1: the names with the 6-hex token an install made before 3.1.81 has ($null: no 12-hex token)
    $short = Get-SISetupShortTokenNames -Names $n
    $long = [ordered]@{}; foreach ($k in $script:SIInstallGlobalNameTypes.Keys) { $long[$k] = [string]$n[$k] }
    foreach ($k in $script:SIInstallGlobalNameTypes.Keys) {
        if ($k -eq 'SqlServer' -and -not ($Ctx.Data -or $Ctx.Pro)) { continue }
        $rec = [string](Get-SIInstallProp $recorded $k)
        if ($rec) { if ($rec -ne $n[$k]) { $kept += $rec }; $n[$k] = $rec; continue }
        . $list
        $type = $script:SIInstallGlobalNameTypes[$k]
        $names = @($inRg | Where-Object { [string](Get-SIInstallProp $_ 'ResourceType') -eq $type -or [string](Get-SIInstallProp $_ 'Type') -eq $type } | ForEach-Object { [string](Get-SIInstallProp $_ 'Name') })
        try { $pick = Select-SIInstallExistingName -Existing $names -Wanted $n[$k] -Legacy $legacy[$k] -Prefix $script:SIInstallGlobalNamePrefixes[$k] -Kind $k -ResourceGroup ([string]$n.ResourceGroup) }
        catch {
            # review round 2 (item 3): the guided install's own words -- an action and the resume command, not a bare throw
            if (-not $_.Exception.Data['SISetupNamesAmbiguous']) { throw }
            throw (New-SIInstallFailure -Message ("{0}" -f ($_.Exception.Message -replace ' Remove \(or move.*$', '')) `
                -ActionText ('Remove (or move to another resource group) the ones that do not belong to this install -- or, if they are not SecurityInsight''s, choose another resource group name in the wizard -- then run the install command again:') `
                -Command $Ctx.ResumeCommand)
        }
        if ($pick) { if ($pick -ne $n[$k]) { $kept += $pick }; $n[$k] = $pick }
    }
    # GLOBAL-NAME-TOKEN-1 (Invardia 2026-12-04): the resources could not be read (the group itself: 403 / 5xx / 429 / a throw;
    # or it exists and its contents could not be listed) and this install recorded no global name -- STOP with the error, for
    # every name set (not only when a 6-hex token is in play): new names are given only on a CONFIRMED not-found
    $anyRecGlobal = @($script:SIInstallGlobalNameTypes.Keys | Where-Object { [string](Get-SIInstallProp $recorded $_) }).Count -gt 0
    if (-not $anyRecGlobal -and ($rgUnknown -or ($rgSeen -and $readFailed))) {
        $why = if ($rgUnknown) { 'it could not be read' + $(if ($rgUnknownWhy) { " ($rgUnknownWhy)" } else { '' }) } else { 'it exists, but what is in it could not be read' + $(if ($rgUnknownWhy) { " ($rgUnknownWhy)" } else { '' }) }
        throw (New-SIInstallFailure -Message ('The resource group {0}: {1}, so setup cannot tell whether SecurityInsight is already installed there or which names it uses. Nothing was created.' -f [string]$n.ResourceGroup, $why) `
            -ActionText ('Give the account that runs the install Reader (or Contributor) on the resource group {0} (Azure portal: the resource group > Access control (IAM) > Add role assignment), then run the install command again:' -f [string]$n.ResourceGroup) `
            -Command $Ctx.ResumeCommand)
    }
    # framework 12.11d item 2: an install that already uses a 6-hex token (its recorded token, or a name of its own kept above --
    # a half-made install of an earlier release) KEEPS it: every name of it not found yet gets that token too, never a
    # 12-hex name beside its 6-hex ones
    if ($short) {
        $recTok = [string](Get-SIInstallProp $recorded 'InstallToken')
        $uses6 = ($recTok -cmatch '^[0-9a-f]{6}$')
        # review round 1 (HIGH 1): the resource group EXISTS and nothing is recorded for this install, but what is in it is not
        # known -- the 12-hex names are NEVER used then (an install of an earlier release in it would get a second set):
        #   * the read FAILED: setup stops in plain words (it cannot tell whether SecurityInsight is there, nor its names);
        #   * the read answered an EMPTY group: the 6-hex names (what every earlier release would name it) -- an empty answer
        #     cannot be told apart from one that hides resources, and the 6-hex names are the install's own if one is there;
        #     the 6-hex token is the first half of the same hash, so a new install there is still unique per install.
        $anyRec = @($short.Keys | Where-Object { [string](Get-SIInstallProp $recorded $_) }).Count -gt 0
        if (-not $anyRec -and ($rgUnknown -or ($rgSeen -and $readFailed))) {
            # review round 2 (item 1): the group itself could not be read (403, 5xx / 429 after the retries) -- unknown, never "missing"
            $why = if ($rgUnknown) { 'it could not be read' } else { 'it exists, but what is in it could not be read' + $(if ($rgUnknownWhy) { " ($rgUnknownWhy)" } else { '' }) }
            throw (New-SIInstallFailure -Message ('The resource group {0}: {1}, so setup cannot tell whether SecurityInsight is already installed there or which names it uses. Nothing was created.' -f [string]$n.ResourceGroup, $why) `
                -ActionText ('Give the account that runs the install Reader (or Contributor) on the resource group {0} (Azure portal: the resource group > Access control (IAM) > Add role assignment), then run the install command again:' -f [string]$n.ResourceGroup) `
                -Command $Ctx.ResumeCommand)
        }
        if ($rgSeen -and -not $anyRec -and -not @($inRg).Count) {
            # review round 2 (item 2): an EMPTY group with nothing recorded gets the 6-hex names ONLY when it carries SecurityInsight's
            # own group tags (product si: an install of an earlier release made it -- its resources may simply not be listable);
            # an untagged group someone made ready for the install (#223, the Support app's least-privilege mode) is a NEW install: 12 hex
            if (Test-SIInstallGroupIsOurs -Group $rgObj) { $uses6 = $true; $Ctx.Facts['namesShortTokenWhy'] = 'the resource group carries SecurityInsight''s tags and its listing was empty' }
        }
        if ($uses6 -and [string]$n['InstallToken'] -cmatch '^[0-9a-f]{12}$' -and -not ([string]$n['InstallToken']).StartsWith($recTok, [StringComparison]::Ordinal)) {
            # the recorded token came from another install id than today's derivation: the record wins
            $short = [ordered]@{ StorageAccount = 'stsi{0}' -f $recTok; Acr = 'acrsi{0}' -f $recTok; KeyVault = 'kv-si-{0}' -f $recTok; SqlServer = 'sql-si-{0}' -f $recTok }
            $n['InstallToken'] = $recTok
        }
        if (-not $uses6) { foreach ($k in $short.Keys) { if ([string]$n[$k] -and [string]$n[$k] -ceq [string]$short[$k]) { $uses6 = $true; break } } }
        if ($uses6) {
            foreach ($k in $short.Keys) { if ([string]$n[$k] -ceq [string]$long[$k]) { $n[$k] = [string]$short[$k] } }
            if ([string]$n['InstallToken'] -cmatch '^[0-9a-f]{12}$') { $n['InstallToken'] = ([string]$n['InstallToken']).Substring(0, 6) }
        }
    }
    # Framework section 5.5 (OPEN-30): the names INSIDE the group that the new install names changed (log-si, dce-si, cae-si). An
    # earlier run's record wins; else the one of that kind already in the group (today's name or an earlier one) -- an
    # existing install in a group of the customer's own naming never gets a second workspace, endpoint or environment. A
    # workspace the customer named, or an existing workspace they chose, is theirs and is left alone.
    $wsOwn = ([string]$Ctx.Values['workspaceMode'] -eq 'existing' -and $Ctx.Values['workspaceId']) -or (@($Ctx.Explicit) -contains 'workspaceName' -and $Ctx.Values['workspaceName'])
    foreach ($k in $script:SIInstallGroupNameTypes.Keys) {
        if ($k -eq 'Workspace' -and $wsOwn) { continue }
        $rec = [string](Get-SIInstallProp $recorded $k)
        if ($rec) { if ($rec -ne $n[$k]) { $kept += $rec }; $n[$k] = $rec; continue }
        if ([string]$n[$k] -ceq [string]$legacy[$k]) { continue }
        . $list
        $type = $script:SIInstallGroupNameTypes[$k]
        # (the private environment cae-si-private is decided below, never taken as the install's own environment here)
        $names = @($inRg | Where-Object { [string](Get-SIInstallProp $_ 'ResourceType') -eq $type -or [string](Get-SIInstallProp $_ 'Type') -eq $type } | ForEach-Object { [string](Get-SIInstallProp $_ 'Name') } | Where-Object { $_ -cne 'cae-si-private' })
        $pick = Select-SISetupExistingName -Existing $names -Wanted $n[$k] -Legacy @($legacy[$k]) -Prefix $script:SIInstallGroupNamePrefixes[$k] -Kind $k -ResourceGroup ([string]$n.ResourceGroup)
        if ($pick) { if ($pick -ne $n[$k]) { $kept += $pick }; $n[$k] = $pick }
    }
    # #681: an install moved onto private networking (setup\Set-SIPrivateNetworking.ps1) runs in cae-si-private: every later
    # setup run keeps using that environment (only when the install asks for private networking -- nothing is read otherwise)
    if ([bool]$Ctx.Values['privateNetwork'] -and (Get-Command -Name Get-SIPrivateNetworkNames -ErrorAction SilentlyContinue)) {
        . $list
        $pv = (Get-SIPrivateNetworkNames).PrivateEnvironment
        if (@($inRg | Where-Object { ([string](Get-SIInstallProp $_ 'ResourceType') -eq 'Microsoft.App/managedEnvironments' -or [string](Get-SIInstallProp $_ 'Type') -eq 'Microsoft.App/managedEnvironments') -and [string](Get-SIInstallProp $_ 'Name') -eq $pv }).Count) {
            if ($n['ContainerEnv'] -ne $pv) { $kept += $pv }; $n['ContainerEnv'] = $pv
        }
    }
    # CR5 step 2: the component names. Only when they differ from today's (SI_Setup_NewInstallNames on) is there anything to
    # decide -- with the setting off this block changes nothing and reads nothing.
    $keys = @($script:SIInstallComponentNameTypes.Keys)
    $recComp = @($keys | Where-Object { [string](Get-SIInstallProp $recorded $_) })
    if ($recComp.Count) {
        foreach ($k in $keys) { $rec = [string](Get-SIInstallProp $recorded $k); if ($rec) { if ($rec -ne $n[$k]) { $kept += $rec }; $n[$k] = $rec } }
        foreach ($dk in 'WebAppDisplayName', 'SqlAdminGroupDisplayName', 'SqlAdminGroupName') { $rd = [string](Get-SIInstallProp $recorded $dk); if ($rd) { $n[$dk] = $rd } }
    }
    elseif (@($keys | Where-Object { [string]$n[$_] -cne [string]$legacy[$_] }).Count) {
        . $list
        # 3.1.115 (live 2026-12-24): the install command run again (no -Resume, so nothing recorded) on an install made with the NEW
        # names. The updater job and the MCP server carry the same name in both schemes, so the check below took it for an earlier
        # install, made a second set of identities beside its own and moved the updater to one of them. A component that is there
        # under a name ONLY the new scheme has decides first, component by component: the new name when it is there (also when a
        # run of that fault left the earlier one beside it), the earlier name when only that is there, else the new name.
        $newOnly = @{}; $oldOnly = @{}
        foreach ($k in $keys) {
            if (-not [string]$n[$k] -or [string]$n[$k] -ceq [string]$legacy[$k]) { continue }
            $type = $script:SIInstallComponentNameTypes[$k]
            $there = @($inRg | Where-Object { [string](Get-SIInstallProp $_ 'ResourceType') -eq $type -or [string](Get-SIInstallProp $_ 'Type') -eq $type } | ForEach-Object { [string](Get-SIInstallProp $_ 'Name') })
            if ($there -contains [string]$n[$k]) { $newOnly[$k] = $true } elseif ([string]$legacy[$k] -and $there -contains [string]$legacy[$k]) { $oldOnly[$k] = $true }
        }
        # 3.1.121 (U3 / F3): BOTH identities of a role are there -- left by that fault, or a planned identity move that is under way.
        # Only the install's own record of the move tells: made but not switched = the jobs still sign in as the EARLIER one, which
        # stays. A record that cannot be read stops the run (the wrong answer would give the jobs an identity without its rights).
        $moveNames = Get-SIInstallMovingIdentityNames -Ctx $Ctx -InRg $inRg -Keys @($newOnly.Keys)
        foreach ($k in @($moveNames.Keys)) { $newOnly.Remove($k); $n[$k] = [string]$moveNames[$k]; $kept += [string]$moveNames[$k] }
        $existing = Test-SIInstallHasTodayComponents -InRg $inRg -Legacy $legacy
        if ($newOnly.Count -or $moveNames.Count) {
            foreach ($k in $keys) { if ($oldOnly[$k]) { $kept += [string]$legacy[$k]; $n[$k] = [string]$legacy[$k] } }
        }
        elseif ($existing -or $readFailed) {
            foreach ($k in $keys) { if ([string]$n[$k] -cne [string]$legacy[$k]) { $kept += [string]$legacy[$k]; $n[$k] = [string]$legacy[$k] } }
            # the display names too: an existing install's directory objects are renamed by the update (SI-DisplayNames.ps1),
            # never by a setup run -- a setup run finds them under either name and leaves the name they have
            foreach ($dk in 'WebAppDisplayName', 'SqlAdminGroupDisplayName', 'SqlAdminGroupName') { $n[$dk] = [string]$legacy[$dk] }
        }
    }
    # review round 2 (item 7): the TENANT-level names a run recorded (the sign-in app, the SQL admin group) are the install's in
    # every resource group -- kept also when the group-scoped names were dropped for another group
    foreach ($dk in 'WebAppDisplayName', 'SqlAdminGroupDisplayName', 'SqlAdminGroupName') { $rd = [string](Get-SIInstallProp $recorded $dk); if ($rd) { $n[$dk] = $rd } }
    # the kept names, one per pipeline item (callers wrap the call in @())
    @($kept | Select-Object -Unique)
}

# CR5 step 2 (#655): the components inside the install's resource group, and the Azure type each one is
$script:SIInstallComponentNameTypes = [ordered]@{
    ManagedIdentity = 'Microsoft.ManagedIdentity/userAssignedIdentities'
    WebApp          = 'Microsoft.App/containerApps'
    McpApp          = 'Microsoft.App/containerApps'
    UpdaterJob      = 'Microsoft.App/jobs'
    WebIdentity     = 'Microsoft.ManagedIdentity/userAssignedIdentities'
    McpIdentity     = 'Microsoft.ManagedIdentity/userAssignedIdentities'
    UpdaterIdentity = 'Microsoft.ManagedIdentity/userAssignedIdentities'
    TaggingIdentity = 'Microsoft.ManagedIdentity/userAssignedIdentities'
}

function Test-SIInstallHasTodayComponents {
    <# PURE. Does the resource group (-InRg: its resources, Name + ResourceType / Type) hold any component under TODAY's name
       (-Legacy: today's names table)? Then it is an existing install, and it keeps today's names. The MCP server and the
       updater job carry the same name in both schemes, so they count too. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$InRg = @(), [Parameter(Mandatory)][System.Collections.IDictionary]$Legacy)
    foreach ($k in $script:SIInstallComponentNameTypes.Keys) {
        $type = $script:SIInstallComponentNameTypes[$k]; $want = [string]$Legacy[$k]
        if (-not $want) { continue }
        $hit = @(@($InRg) | Where-Object { $_ -and ([string](Get-SIInstallProp $_ 'ResourceType') -eq $type -or [string](Get-SIInstallProp $_ 'Type') -eq $type) -and [string](Get-SIInstallProp $_ 'Name') -eq $want })
        if ($hit.Count) { return $true }
    }
    $false
}

function Save-SIInstallNames {
    <# Records the install's globally unique names in its state (facts.names) -- only once preflight found them free or
       already the install's, so a name that was taken is never pinned for the next run. CR5 step 2: the component names and
       the sign-in app's display name too, so a resume never switches an install between today's and the new names. #>
    param([Parameter(Mandatory)]$Ctx)
    $rec = [ordered]@{}
    foreach ($k in $script:SIInstallGlobalNameTypes.Keys) { if ($k -ne 'SqlServer' -or ($Ctx.Data -or $Ctx.Pro)) { $rec[$k] = [string]$Ctx.Names[$k] } }
    foreach ($k in @($script:SIInstallComponentNameTypes.Keys) + 'WebAppDisplayName' + 'SqlAdminGroupDisplayName' + 'SqlAdminGroupName') { if ([string]$Ctx.Names[$k]) { $rec[$k] = [string]$Ctx.Names[$k] } }
    # framework section 5.5: the resource group and the names inside it, and the install id <t> was made from -- a resume (and every
    # later run of this install) keeps them, whatever a later release's defaults are (Resolve-SIInstallDefaultResourceGroup)
    foreach ($k in @('ResourceGroup') + @($script:SIInstallGroupNameTypes.Keys) + 'InstallToken' + 'NamingInstallId') { if ([string]$Ctx.Names[$k]) { $rec[$k] = [string]$Ctx.Names[$k] } }
    $Ctx.Facts['names'] = $rec
}

function Get-SIInstallNameTakenText {
    <#
        The reason a free-looking global name is not free: used in ANOTHER resource group of this subscription, or (not
        found here at all) by another subscription or tenant -- names of this kind are unique across all of Azure.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$What, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Type)
    $here = $null
    try { $here = @(Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIArmResource' -Arguments ([ordered]@{ ResourceType = $Type; Name = $Name; SubscriptionId = [string]$Ctx.Values['subscriptionId']; ErrorAction = 'SilentlyContinue' }) | Where-Object { $_ }) } catch { }
    if ($here -and @($here).Count) {
        return ('the {0} name {1} is used by the resource group {2} in this subscription' -f $What, $Name, [string](Get-SIInstallProp @($here)[0] 'ResourceGroupName'))
    }
    'the {0} name {1} is taken by another Azure subscription or tenant ({0} names are unique across all of Azure)' -f $What, $Name
}

function Test-SIInstallNamesFromInstallId {
    <# PURE apart from reading $Ctx. Framework 12.11d: are the globally unique names made from an install id of its OWN (Invardia's
       install id, or -InstallId) -- then another resource group name gives the SAME names. $false when they follow the resource
       group: the id derived from tenant | subscription | resource group (Get-SISetupDerivedInstallId), SecurityInsight's
       default id, or the earlier pattern (no install id recorded: the names follow the resource group's name). #>
    param([Parameter(Mandatory)]$Ctx)
    $nid = "$(Get-SIInstallProp $Ctx.Names 'NamingInstallId')".Trim()
    if (-not $nid -or $nid -ieq 'securityinsight') { return $false }
    $tid = [string]$Ctx.Values['tenantId']; $sub = [string]$Ctx.Values['subscriptionId']
    if ($tid.Trim() -and $sub.Trim() -and $nid -ieq (Get-SISetupDerivedInstallId -TenantId $tid -SubscriptionId $sub -ResourceGroup ([string]$Ctx.Names.ResourceGroup))) { return $false }
    $true
}

function Get-SIInstallNameWayOutText {
    <# PURE apart from reading $Ctx. Framework 12.11d item 3: the way out when a globally unique name is taken, right for how the
       names are made. Names that follow the resource group: choose another resource group name (an earlier run's names are
       recorded for ITS group only, so another group gets its own -- review round 1). Names made from the install's own id
       (Invardia's): another resource group name gives the same names, so the way out is the earlier holder or a new install id.
         -DeletedKeyVault   a deleted Key Vault (no purge protection) holds the name: purge it if it is yours;
         -ProtectedKeyVault a deleted Key Vault WITH purge protection holds it (-ProtectedUntil: its purge date): it cannot be
                            purged -- never advised;
         -DeletedUnknown    a create said a deleted vault holds it, purge protection unknown: no purge advice either. #>
    param([Parameter(Mandatory)]$Ctx, [string]$DeletedKeyVault = '', [string]$ProtectedKeyVault = '', [string]$ProtectedUntil = '', [string]$DeletedUnknown = '')
    $sub = [string]$Ctx.Values['subscriptionId']
    $lead = ''
    if ($DeletedKeyVault) { $lead = "Purge the deleted Key Vault $DeletedKeyVault if it is yours (Azure portal: Key vaults > Manage deleted vaults > subscription $sub > $DeletedKeyVault > Purge). " }
    elseif ($ProtectedKeyVault) { $lead = ("The deleted Key Vault {0} has purge protection: it cannot be purged and keeps its name{1}. " -f $ProtectedKeyVault, $(if ($ProtectedUntil) { " until $ProtectedUntil" } else { ' until its retention ends' })) }
    elseif ($DeletedUnknown) { $lead = ("A deleted Key Vault holds the name {0}. If it was this install's own, run the install command again: setup recovers it with its keys and secrets. " -f $DeletedUnknown) }
    $or = [bool]($DeletedKeyVault -or $DeletedUnknown)
    if (Test-SIInstallNamesFromInstallId -Ctx $Ctx) {
        $nid = "$(Get-SIInstallProp $Ctx.Names 'NamingInstallId')".Trim()
        return ($lead + ("These names are made from this install's id ({0}), so another resource group name gives the same names. The name is held by an earlier install made with the same install id (in another subscription or tenant, or deleted but still holding the name): remove it there if it is yours, or start a new install on the installation page, which gives a new install id and new names. Then run the install command again:" -f $nid))
    }
    $lead + $(if ($or) { 'Or choose' } else { 'Choose' }) + ' another resource group name in the wizard: these names are made from it, so they all follow it. Then run the install command again:'
}

# review rounds 1 + 2 (LOW): the name-conflict answers of each create, per Microsoft Learn's error-code references -- each a
# regex over the error text; only these count:
#   storage    StorageAccountAlreadyTaken ("The storage account named X is already taken."), StorageAccountInAnotherResourceGroup
#              ("The account X is already in another resource group in this subscription.")
#   Key Vault  VaultAlreadyExists ("The vault name 'X' is already in use. ..."); the SOFT-DELETED case is ConflictError with
#              "soft delete" / "deleted state" in its message (it names no vault: the one vault the install creates is meant)
#   registry   the name check's reason AlreadyExists, and "... is already in use" (the create's text). UNVERIFIED (kept, not
#              documented on Learn as create codes): AlreadyInUse, RegistryNameNotAvailable
#   SQL        ServerAlreadyExists, NameAlreadyExists (ServerNameAlreadyExists is PostgreSQL's, not Azure SQL's -- dropped)
$script:SIInstallNameConflictCodes = [ordered]@{
    StorageAccount = @('\bStorageAccountAlreadyTaken\b', '\bStorageAccountInAnotherResourceGroup\b')
    KeyVault       = @('\bVaultAlreadyExists\b')
    Acr            = @('\bAlreadyExists\b', '(?i)\bis already in use\b', '\bAlreadyInUse\b', '\bRegistryNameNotAvailable\b')
    SqlServer      = @('\bServerAlreadyExists\b', '\bNameAlreadyExists\b')
}
$script:SIInstallKvSoftDeletedConflict = '(?s)\bConflictError\b.*(?i:soft[- ]?delet|deleted state)'

function Test-SIInstallNameToken {
    <# PURE. Does -Text name -Name as a whole token -- not inside a longer name, and not as a segment of a resource id / scope
       path (a '/' on either side)? Quoted, spaced, or followed by '.' (a DNS name, the end of a sentence) all count. #>
    param([AllowEmptyString()][string]$Text, [string]$Name)
    if (-not $Name) { return $false }
    [regex]::IsMatch("$Text", ('(?<![A-Za-z0-9_/-]){0}(?![A-Za-z0-9_/-])' -f [regex]::Escape($Name)), 'IgnoreCase')
}

function Get-SIInstallNameConflictFailure {
    <#
        PURE apart from reading $Ctx. Framework 12.11d item 3: a CREATE that Azure refused because a globally unique name is
        taken (or held by a deleted vault) -- caught where the step failed, said in plain words with the way out, never a raw
        409. Only the real conflict codes of that resource kind (SIInstallNameConflictCodes) AND the kind's exact name as a whole
        token (never inside a resource id / scope path). -Text: the step's error text. Returns @{ Message; ActionText } or $null.
    #>
    param([Parameter(Mandatory)]$Ctx, [AllowEmptyString()][AllowNull()][string]$Text)
    $t = "$Text"
    $n = $Ctx.Names
    $hit = $null
    $del = ''
    foreach ($k in $script:SIInstallNameConflictCodes.Keys) {
        $codes = @($script:SIInstallNameConflictCodes[$k])
        if (-not @($codes | Where-Object { [regex]::IsMatch($t, $_) }).Count) { continue }
        if (Test-SIInstallNameToken -Text $t -Name ([string]$n[$k])) { $hit = $k; break }
    }
    # the soft-deleted Key Vault: ConflictError + "soft delete" / "deleted state" -- its message names no vault
    if (-not $hit -and [string]$n['KeyVault'] -and [regex]::IsMatch($t, $script:SIInstallKvSoftDeletedConflict)) { $hit = 'KeyVault'; $del = [string]$n['KeyVault'] }
    if (-not $hit) { return $null }
    $what = Get-SISetupKindText -Kind $hit
    $why = if ($del) { 'a deleted Key Vault still holds it' } else { "it is taken by another resource -- in another resource group, subscription or tenant ($what names are unique across all of Azure)" }
    @{
        Message    = ('Azure did not create the {0} {1}: {2}. Nothing else was changed for it.' -f $what, [string]$n[$hit], $why)
        ActionText = (Get-SIInstallNameWayOutText -Ctx $Ctx -DeletedUnknown $del)
    }
}

function Get-SIInstallGlobalNameProblems {
    <#
        Reads only. The name checks of preflight-names for the storage account, Key Vault and container registry (the SQL server
        is checked by the Pro step): for each name NOT in -Skip, it is this install's (found in its resource group), or free, or
        a problem in plain words. Returns @{ Problems; DeletedKeyVaults; Kept; ProtectedKeyVaults; ProtectedUntil }. Run again by the resource-group step for the
        names whose resource provider was registered there (framework 12.11d item 3: a taken name is always said, even when
        preflight could not ask).
    #>
    param([Parameter(Mandatory)]$Ctx, [string[]]$Skip = @())
    $n = $Ctx.Names; $v = $Ctx.Values; $sub = [string]$v['subscriptionId']
    $problems = @(); $cmds = @(); $keptNames = @(); $prot = @(); $protUntil = ''
    # storage account
    $sa = $null
    if ($Skip -notcontains $n.StorageAccount) { $sa = Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIAzStorageAccount' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = $n.StorageAccount; ErrorAction = 'SilentlyContinue' }) }
    if (-not $sa -and $Skip -notcontains $n.StorageAccount) {
        $av = Invoke-SIInstallAz -Ctx $Ctx -Command 'Test-SIStorageAccountNameAvailability' -Arguments ([ordered]@{ Name = $n.StorageAccount; SubscriptionId = $sub; ErrorAction = 'SilentlyContinue' })
        if ($av -and -not [bool](Get-SIInstallProp $av 'NameAvailable')) { $problems += (Get-SIInstallNameTakenText -Ctx $Ctx -What 'storage account' -Name $n.StorageAccount -Type $script:SIInstallGlobalNameTypes.StorageAccount) }
    }
    # Key Vault (a deleted vault keeps its name until it is purged)
    $kv = $null
    if ($Skip -notcontains $n.KeyVault) { $kv = Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIKeyVault' -Arguments ([ordered]@{ VaultName = $n.KeyVault; ErrorAction = 'SilentlyContinue' }) }
    if ($Skip -contains $n.KeyVault) { }
    elseif ($kv) {
        if ([string](Get-SIInstallProp $kv 'ResourceGroupName') -ne $n.ResourceGroup) { $problems += ('the Key Vault name {0} is used by another resource group' -f $n.KeyVault) }
    } else {
        $chk = Invoke-SIInstallAz -Ctx $Ctx -Command 'Test-SIKeyVaultNameAvailability' -Arguments ([ordered]@{ Name = $n.KeyVault; SubscriptionId = $sub; ErrorAction = 'SilentlyContinue' })
        if ($chk -and -not [bool](Get-SIInstallProp $chk 'NameAvailable')) {
            $deleted = Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIKeyVault' -Arguments ([ordered]@{ VaultName = $n.KeyVault; Location = [string]$v['location']; InRemovedState = $true; ErrorAction = 'SilentlyContinue' })
            # framework installer rule 11: a re-install RECOVERS the install's own soft-deleted vault (the infrastructure
            # step; with purge protection it cannot be purged at all) -- only another resource group's deleted vault
            # still holds the name
            $delRg = if ([string](Get-SIInstallProp $deleted 'ResourceId') -match '(?i)/resourceGroups/([^/]+)/') { $Matches[1] } else { '' }
            if ($deleted -and $delRg -and $delRg -eq $n.ResourceGroup) { $keptNames += ('{0} (soft-deleted: it is recovered, with its keys and secrets)' -f $n.KeyVault) }
            elseif ($deleted -and [bool](Get-SIInstallProp $deleted 'EnablePurgeProtection')) {
                # review round 1 (LOW 7): purge protection -- it cannot be purged, so purging is never advised
                $until = "$(Get-SIInstallProp $deleted 'ScheduledPurgeDate')".Trim()
                $problems += ('a deleted Key Vault with purge protection holds the name {0}{1}' -f $n.KeyVault, $(if ($until) { " until $until" } else { '' }))
                $prot += $n.KeyVault; if ($until) { $protUntil = $until }
            }
            elseif ($deleted) { $problems += ('a deleted Key Vault still holds the name {0}' -f $n.KeyVault); $cmds += $n.KeyVault }
            else { $problems += (Get-SIInstallNameTakenText -Ctx $Ctx -What 'Key Vault' -Name $n.KeyVault -Type $script:SIInstallGlobalNameTypes.KeyVault) }
        }
    }
    # container registry
    $acr = $null
    if ($Skip -notcontains $n.Acr) { $acr = (Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerRegistry' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = $n.Acr })).Value }
    if (-not $acr -and $Skip -notcontains $n.Acr) {
        $chk = (Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Test-SIContainerRegistryName' -Arguments ([ordered]@{ Name = $n.Acr })).Value
        if ($chk -and -not [bool](Get-SIInstallProp $chk 'nameAvailable')) { $problems += (Get-SIInstallNameTakenText -Ctx $Ctx -What 'container registry' -Name $n.Acr -Type $script:SIInstallGlobalNameTypes.Acr) }
    }
    @{ Problems = @($problems); DeletedKeyVaults = @($cmds); Kept = @($keptNames); ProtectedKeyVaults = @($prot); ProtectedUntil = $protUntil }
}

function Get-SIInstallReaderScopes {
    <# PURE. What SecurityInsight reads in Azure, as role-assignment scopes. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Values)
    switch ([string]$Values['collectionScope']) {
        'managementGroup' { @('/providers/Microsoft.Management/managementGroups/{0}' -f $Values['managementGroupId']) }
        'tenantRoot'      { @('/providers/Microsoft.Management/managementGroups/{0}' -f $Values['tenantId']) }
        default           { @('/subscriptions/{0}' -f $Values['subscriptionId']) }
    }
}

function Get-SIInstallSchedules {
    <#
        PURE. The container jobs' schedules for a daily start hour (UTC). Bootstrap's defaults start at 04:00; every job
        moves by the same number of hours, so the run ORDER (tier classifier -> profilers -> publicip -> correlation ->
        Risk Analysis -> trend -> close-loop -> data sync) is kept.
    #>
    param([ValidateRange(0, 23)][int]$RunHourUtc = 4)
    $shift = $RunHourUtc - 4
    $base = [ordered]@{
        ScheduleEndpoint = '0 4 * * *'; ScheduleIdentity = '30 4 * * *'; ScheduleAzure = '0 5 * * *'; ScheduleSchemaDiscovery = '0 3 * * 0'
        ScheduleRiskAnalysis = '0 6 * * *'; ScheduleRiskAnalysisDetailed = '0 8 * * *'; ScheduleCorrelation = '30 5 * * *'
        ScheduleAssetProperties = '45 5 * * *'; ScheduleCmdb = '0 7 * * *'; ScheduleTrend = '0 9 * * *'
        ScheduleVulnerabilities = '0 10 * * *'; ScheduleDataSync = '30 10 * * *'; ScheduleAssetTagging = '50 5 * * *'
        ScheduleClassifier = '0 1 * * *'; SchedulePublicIp = '15 5 * * *'
    }
    $out = [ordered]@{}
    foreach ($k in $base.Keys) {
        $f = $base[$k] -split ' '
        $f[1] = [string]((([int]$f[1] + $shift) % 24 + 24) % 24)
        $out[$k] = $f -join ' '
    }
    $out
}

function Get-SIInstallJobName {
    <# PURE. Bootstrap's job name for an engine (Container Apps job names are at most 32 characters). #>
    param([Parameter(Mandatory)][string]$Engine)
    # #715: the ServiceNow vulnerability connector's job is caj-si-asset-vulns-servicenow (Get-SIBootstrapJobName)
    $short = switch ($Engine) { 'privilege-tier-classifier' { 'ptc' } 'schema-discovery' { 'schema' } 'templates-publish' { 'templates' } 'asset-vulnerabilities-servicenow' { 'asset-vulns-servicenow' } default { $Engine } }
    'caj-si-{0}' -f $short
}

function Get-SIInstallEngineJobs {
    <#
        PURE. The jobs that carry one engine in the install, as Bootstrap made them: its scheduled job caj-si-<engine>, or
        -- with queue scaling (KEDA by design, #475) -- its producer AND worker. Returns @{ Present; Jobs; Start } with
        Start = the job to start for a run (the producer when the engine runs in parts); Present = $false when neither
        layout is complete.
    #>
    param([Parameter(Mandatory)][string]$Engine, [AllowEmptyCollection()][string[]]$Have = @())
    $j = Get-SIInstallJobName -Engine $Engine
    $p = "$j-producer"; $w = "$j-worker"
    if ($Have -contains $p -and $Have -contains $w) { return [pscustomobject]@{ Present = $true; Jobs = @($p, $w); Start = $p } }
    [pscustomobject]@{ Present = [bool]($Have -contains $j); Jobs = @($j); Start = $j }
}

function Test-SIInstallScopeInside {
    <# PURE. Is a role-assignment scope inside the install's resource group? #>
    param([string]$Scope, [string]$SubscriptionId, [string]$ResourceGroup)
    $rgId = ('/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup).ToLowerInvariant()
    $s = "$Scope".TrimEnd('/').ToLowerInvariant()
    ($s -eq $rgId) -or $s.StartsWith($rgId + '/')
}

function Read-SIInstallGrantReport {
    <#
        PURE. Reads Grant-SIIdentity's report into grants: Azure roles ("[state ] Role on /scope") and API permissions
        ("[state ] Permission (Resource)"), plus the ready-to-run tasks it prints for what it could not grant.
        The line formats are Grant-SIIdentity's own; SIv3-GuidedInstall.Tests.ps1 pins them so they cannot drift apart.
    #>
    param([AllowNull()][string[]]$Lines, [string]$SubscriptionId, [string]$ResourceGroup)
    $roles = New-Object System.Collections.Generic.List[object]
    $perms = New-Object System.Collections.Generic.List[object]
    $tasks = New-Object System.Collections.Generic.List[string]
    $permTasks = New-Object System.Collections.Generic.List[string]
    foreach ($raw in @($Lines)) {
        $l = "$raw"
        # GRANT-READ-1 (3.0.34): UNKNOWN = a grant outside the resource group whose role assignments setup may not read
        if ($l -match '^\s*\[(present|granted|FAILED|MISSING|UNKNOWN|NO-READ)\s*\]\s+(.+?)\s+on\s+(/\S+)\s*$') {
            $roles.Add([pscustomobject]@{ State = $Matches[1]; Role = $Matches[2].Trim(); Scope = $Matches[3]
                Inside = (Test-SIInstallScopeInside -Scope $Matches[3] -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup) })
        } elseif ($l -match '^\s*\[(present|granted|FAILED|MISSING|UNKNOWN|NO-READ|ABSENT)\s*\]\s+(\S+)\s+\(([^)]+)\)(\s+--.*)?\s*$') {
            $perms.Add([pscustomobject]@{ State = $Matches[1]; Permission = $Matches[2]; Resource = $Matches[3].Trim() })
        } elseif ($l -match '^\s*(# Azure role ".+?" on "[^"]+".*)$' -or $l -match '^\s*(az role assignment create .+)$') {
            # #564: the portal-path line (a release before it printed an az command; both are read)
            $tasks.Add($Matches[1].Trim())
        } elseif ($l -match '^\s*(# API permission .+)$') {
            $permTasks.Add($Matches[1].Trim())
        }
    }
    $missing = { param($x) $x.State -in 'FAILED', 'MISSING', 'UNKNOWN', 'NO-READ' }
    $insideTasks = @(); $outsideTasks = @()
    foreach ($t in $tasks) {
        $scope = if ($t -match '^# Azure role ".+?" on "([^"]+)"') { $Matches[1] } elseif ($t -match '--scope\s+"([^"]+)"') { $Matches[1] } else { '' }
        if (Test-SIInstallScopeInside -Scope $scope -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup) { $insideTasks += $t } else { $outsideTasks += $t }
    }
    [pscustomobject]@{
        Roles = $roles.ToArray(); Permissions = $perms.ToArray()
        InsideMissing  = @($roles | Where-Object { $_.Inside -and (& $missing $_) })
        OutsideMissing = @($roles | Where-Object { -not $_.Inside -and (& $missing $_) })
        OutsideNotKnown = @($roles | Where-Object { -not $_.Inside -and $_.State -eq 'UNKNOWN' })
        PermissionsMissing = @($perms | Where-Object { & $missing $_ })
        InsideTasks = $insideTasks; OutsideTasks = $outsideTasks; PermissionTasks = $permTasks.ToArray()
    }
}

function Get-SIInstallTaskLines {
    <# PURE. The ready-to-run lines a product script prints for "someone with the rights": az ..., # ..., -- ..., .\setup\... #>
    param([AllowNull()][string[]]$Lines)
    @($Lines | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^(az |# |-- |\.[\\/]setup[\\/]|CREATE USER |ALTER ROLE )' })
}

# ---------------------------------------------------------------------------------------------------------------
# DATA-SI3-B004: the guided install writes NO settings file (the install's settings are a table written to its database:
# Update-SIInstallConfigFile / Write-SIInstallSettingsToDatabase)
# ---------------------------------------------------------------------------------------------------------------
# ---------------------------------------------------------------------------------------------------------------
# Seams: every call that leaves this process
# ---------------------------------------------------------------------------------------------------------------
function Get-SIInstallDefaultSeams {
    <# The real implementations. Tests replace any of them; Invoke-SIGuidedInstall merges what it is given over these. #>
    @{
        # Azure over plain REST: a SecurityInsight REST function by name. -ErrorAction is honoured for every one of them:
        # a plain function (no common parameters) gets 'SilentlyContinue' as "on an error, return nothing" -- the error is
        # still recorded in $Error, so Invoke-SIInstallAz shows and logs it.
        Az            = {
            param([string]$Command, [System.Collections.IDictionary]$Arguments)
            $a = [ordered]@{}
            if ($Arguments) { foreach ($k in $Arguments.Keys) { $a[$k] = $Arguments[$k] } }
            $fn = Get-Command -Name $Command -ErrorAction Stop
            $ea = $null
            if ($a.Contains('ErrorAction') -and -not $fn.CmdletBinding) { $ea = [string]$a['ErrorAction']; $a.Remove('ErrorAction') }
            if ($ea -eq 'SilentlyContinue' -or $ea -eq 'Ignore') { try { & $Command @a } catch { $null } }
            else { & $Command @a }
        }
        Token         = {
            param([string]$Resource, [bool]$Fresh)
            # the signed-in person's token for that resource (setup's own sign-in, in memory); -Fresh asks for a new one
            $t = Get-SIAzureToken -Resource $Resource -ForceRefresh:$Fresh
            if ($t -is [System.Security.SecureString]) { $t = (New-Object System.Net.NetworkCredential('', $t)).Password }
            [string]$t
        }
        Graph         = {
            param([string]$Method, [string]$Uri, $Body, [string]$Token)
            $hostWhy = Test-SITokenHost -Resource 'https://graph.microsoft.com/' -Uri $Uri; if ($hostWhy) { throw ('Microsoft Graph {0}' -f $hostWhy) }
            $a = @{ Method = $Method; Uri = $Uri; Headers = @{ Authorization = 'Bearer ' + $Token }; ErrorAction = 'Stop' }
            # a /$count read (#507: the tenant's size for the database tier) needs Graph's advanced query header
            if ($Uri -match '/\$count(\?|$)') { $a.Headers['ConsistencyLevel'] = 'eventual' }
            if ($null -ne $Body) { $a.ContentType = 'application/json'; $a.Body = ($Body | ConvertTo-Json -Depth 6 -Compress) }
            # #548: through the support recorder in an Invardia support session (Invoke-SIRestMethod), else Invoke-RestMethod
            Invoke-SIRestMethod @a
        }
        Sql           = {
            param([string]$Server, [string]$Database, [string]$Query, [string]$Mode, [string]$Token)
            $cn = New-Object System.Data.SqlClient.SqlConnection(('Server=tcp:{0},1433;Database={1};Encrypt=True;TrustServerCertificate=False;Connection Timeout=30;' -f $Server, $Database))
            $cn.AccessToken = $Token
            try {
                $cn.Open(); $c = $cn.CreateCommand(); $c.CommandText = $Query; $c.CommandTimeout = 0
                if ($Mode -eq 'nonquery') { [void]$c.ExecuteNonQuery() }
                else {
                    # the first value, read to the end: an error after the answer counts too
                    $rd = $c.ExecuteReader(); $v = $null
                    try { if ($rd.Read()) { $v = $rd.GetValue(0) }; while ($rd.NextResult()) { } } finally { $rd.Dispose() }
                    $v
                }
            } finally { $cn.Dispose() }
        }
        Script        = {
            param([string]$Path, [System.Collections.IDictionary]$Arguments)
            if (-not $Arguments) { $Arguments = @{} }
            $text = New-Object System.Collections.Generic.List[string]
            $objects = New-Object System.Collections.Generic.List[object]
            $err = $null
            $global:LASTEXITCODE = 0
            try {
                & $Path @Arguments *>&1 | ForEach-Object {
                    $item = $_; $line = $null
                    if ($item -is [System.Management.Automation.InformationRecord]) { $line = [string]$item.MessageData }
                    elseif ($item -is [System.Management.Automation.WarningRecord]) { $line = 'WARNING: ' + $item.Message }
                    elseif ($item -is [System.Management.Automation.ErrorRecord]) { $line = 'ERROR: ' + $item.Exception.Message }
                    elseif ($item -is [System.Management.Automation.VerboseRecord] -or $item -is [System.Management.Automation.DebugRecord]) { return }
                    elseif ($item -is [string]) { $line = $item }
                    else { $objects.Add($item) }
                    if ($null -ne $line) {
                        foreach ($l in ($line -split "`r?`n")) {
                            $text.Add($l); Write-Host ('      ' + $l)
                            # #564: a product script's sub-step header becomes a 'started' event of the running step
                            if (Test-SIInstallSubStepLine -Line $l) { Send-SIInstallProgress -Message $l }
                        }
                    }
                }
            } catch { $err = $_.Exception.Message }
            [pscustomobject]@{ ExitCode = $(if ($err) { 1 } else { [int]$global:LASTEXITCODE }); Text = $text.ToArray(); Objects = $objects.ToArray(); Error = $err }
        }
        # #564: this machine's public IPv4 address (the install's SQL firewall rule AllowSetupHost); '' when unknown
        PublicIp      = {
            foreach ($u in 'https://api.ipify.org', 'https://ifconfig.me/ip') {
                try {
                    $r = Invoke-SIAzRestHttp -Method GET -Uri $u -Headers @{ Accept = 'text/plain' } -TimeoutSec 15
                    $t = ([string]$r.Content).Trim()
                    if ([int]$r.StatusCode -eq 200 -and $t -match '^\d{1,3}(\.\d{1,3}){3}$') { return $t }
                } catch { }
            }
            ''
        }
        ReadSecret    = { param([string]$Prompt) Read-Host -Prompt $Prompt -AsSecureString }
        IsInteractive = { try { [Environment]::UserInteractive -and -not [Console]::IsInputRedirected } catch { $false } }
        Sleep         = { param([int]$Seconds) Start-Sleep -Seconds $Seconds }
        Now           = { [datetime]::UtcNow }
        Print         = { param([string]$Text, [string]$Color) if ($Color) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text } }
    }
}

# The mark the installer's own Key Vault Secrets Officer carries on Azure's side (the role assignment's description).
$script:SIInstallKvOfficerMark = 'SecurityInsight setup: the installer''s access for the install''s own secrets -- removed again when the install finishes'
# #1098: the mark of the installer's temporary Key Vault Crypto Officer (the web app's sign-in key SI-Web-KeyRing is made with it)
$script:SIInstallKvCryptoOfficerMark = 'SecurityInsight setup: the installer''s access for the web app''s sign-in key -- removed again when the install finishes'

function Set-SIInstallKvAccess {
    <# The installing person's temporary rights on the install's own vault (Secrets Officer; Crypto Officer), only what is
       missing, each with its own mark; removed again at the end (Complete-SIInstallKvOfficer). Also on a run that goes on with
       the Key Vault step done: another person may be the one who installs now (2026-12-27: that person could read nothing). #>
    param([Parameter(Mandatory)]$Ctx)
    $kvId = [string]$Ctx.Facts['keyVaultId']; $oid = [string]$Ctx.Facts['userObjectId']; $n = $Ctx.Names
    if (-not $kvId -or -not $oid) { return }
    $have = @(Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIAzRoleAssignment' -Arguments ([ordered]@{ ObjectId = $oid; Scope = $kvId; RoleDefinitionName = 'Key Vault Secrets Officer'; ErrorAction = 'SilentlyContinue' }))
    if (-not $have.Count) {
        # the grant carries its own mark (the assignment's description), so the end of the install finds it even when
        # this record (kvOfficerGrantedAt) is lost -- Complete-SIInstallKvOfficer
        $null = Invoke-SIInstallAz -Ctx $Ctx -Command 'New-SIAzRoleAssignment' -Arguments ([ordered]@{ ObjectId = $oid; Scope = $kvId; RoleDefinitionName = 'Key Vault Secrets Officer'; Description = $script:SIInstallKvOfficerMark; ErrorAction = 'Stop' })
        $Ctx.Facts['kvOfficerGrantedAt'] = (& $Ctx.Seams.Now).ToString('o')
    }
    # #1098: and a temporary Key Vault Crypto Officer -- the web app's deploy (Deploy-SIManagement step 4e) makes the web
    # app's sign-in key SI-Web-KeyRing with it (a key needs Crypto Officer; Secrets Officer got HTTP 403 live). Same
    # mechanism: its own mark, removed again at the end with the Secrets Officer (Complete-SIInstallKvOfficer, read back).
    # Never a stop: without it the deploy makes the key through Azure Resource Manager, or the updater makes it.
    try {
        $haveC = @(Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIAzRoleAssignment' -Arguments ([ordered]@{ ObjectId = $oid; Scope = $kvId; RoleDefinitionName = 'Key Vault Crypto Officer'; ErrorAction = 'SilentlyContinue' }))
        if (-not $haveC.Count) {
            $null = Invoke-SIInstallAz -Ctx $Ctx -Command 'New-SIAzRoleAssignment' -Arguments ([ordered]@{ ObjectId = $oid; Scope = $kvId; RoleDefinitionName = 'Key Vault Crypto Officer'; Description = $script:SIInstallKvCryptoOfficerMark; ErrorAction = 'Stop' })
            $Ctx.Facts['kvCryptoOfficerGrantedAt'] = (& $Ctx.Seams.Now).ToString('o')
        }
    } catch {
        Write-SIInstallConsole -Ctx $Ctx -Text ('Your temporary "Key Vault Crypto Officer" on {0} could not be given ({1}); the web app''s sign-in key is made another way, or by the updater.' -f $n.KeyVault, (Protect-SIInstallText ([string]$_.Exception.Message))) -Color Yellow
    }
}

function Get-SIInstallSigninAppBlock {
    <#
        May the person who installs change the sign-in app registration an EARLIER run made? Reads only, never throws. $null =
        yes, not needed, or not read; else @{ Name; AppId }. 2026-12-27: another person than the one who made the app stopped
        there 10 minutes on, with Microsoft Graph's 403. Let in: a role that may change every app, or an owner of BOTH the
        registration and its enterprise application (setup changes both). A step done already needs neither.
    #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        $appId = ([string]$Ctx.Facts['webAppId']).Trim(); $oid = ([string]$Ctx.Facts['userObjectId']).Trim()
        if (-not $appId -or -not $oid -or -not [bool]$Ctx.Values['webApp'] -or @($Ctx.State['completed']) -contains 'web-app') { return $null }
        if (Test-SIInstallSignedInAsApp -Ctx $Ctx) { return $null }
        $roles = @(@(Get-SIInstallProp (Invoke-SIInstallGraph -Ctx $Ctx -Uri 'https://graph.microsoft.com/beta/me/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId') 'value') | Where-Object { $_ } | ForEach-Object { [string](Get-SIInstallProp $_ 'roleTemplateId') })
        if (@($roles | Where-Object { $_ -in @($script:SIInstallConsentAdminRoles) + '62e90394-69f5-4237-9190-012177145e10' }).Count) { return $null }
        $name = ''
        foreach ($k in 'applications', 'servicePrincipals') {
            $o = Invoke-SIInstallGraph -Ctx $Ctx -Uri ("https://graph.microsoft.com/beta/{0}(appId='{1}')?`$select=id,displayName&`$expand=owners(`$select=id)" -f $k, $appId)
            if (-not $o -or -not [string](Get-SIInstallProp $o 'id')) { return $null }
            if (-not $name) { $name = [string](Get-SIInstallProp $o 'displayName') }
            if (-not @(Get-SIInstallProp $o 'owners' | Where-Object { $_ -and [string](Get-SIInstallProp $_ 'id') -ieq $oid }).Count) { return @{ Name = $name; AppId = $appId } }
        }
        $null
    } catch { $null }
}

function Complete-SIInstallKvOfficer {
    <#
        THE END OF A FINISHED INSTALL: the temporary access setup gave on the install's own vault ('Key Vault Secrets Officer';
        #1098: 'Key Vault Crypto Officer') is removed again from the person who finishes this install. Only an assignment
        that carries setup's own mark (its description), directly on this vault, held by THAT PERSON is ever removed: no right of
        anybody else is taken away. A role without the mark is somebody's own and stays, whatever this install's record says; one
        with the mark that somebody else holds (another person may have begun this install) is named and stays. Read back. Returns '' when done or nothing to
        do, else the reason (a warning with what to remove by hand); the record is cleared only when nothing marked is left,
        so the next run tries again. Never throws.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $whys = @(foreach ($r in @(
            @{ Role = 'Key Vault Secrets Officer'; Mark = $script:SIInstallKvOfficerMark; Fact = 'kvOfficerGrantedAt'; For = 'the install''s own secrets' },
            @{ Role = 'Key Vault Crypto Officer'; Mark = $script:SIInstallKvCryptoOfficerMark; Fact = 'kvCryptoOfficerGrantedAt'; For = 'the web app''s sign-in key' })) {
        Complete-SIInstallKvRole -Ctx $Ctx -Role $r.Role -Mark $r.Mark -Fact $r.Fact -For $r.For
    })
    (@($whys | Where-Object { $_ }) -join '; ')
}

function Complete-SIInstallKvRole {
    <# One temporary role on the install's vault (Complete-SIInstallKvOfficer): the finishing person's own assignment with setup's mark; anybody else's is named. Never throws. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Role, [Parameter(Mandatory)][string]$Mark, [Parameter(Mandatory)][string]$Fact, [string]$For = 'the install''s own secrets')
    try {
        $f = $Ctx.Facts
        if (-not ($f -is [System.Collections.IDictionary])) { return '' }
        $kvId = [string]$f['keyVaultId']; $me = [string]$f['userObjectId']
        if (-not $kvId) { return '' }
        $name = $Role
        $held = @{ All = @() }
        $read = { $held.All = @(Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIAzRoleAssignment' -Arguments ([ordered]@{ Scope = $kvId; RoleDefinitionName = $name; ErrorAction = 'Stop' }) | Where-Object { $_ })
                  @($held.All | Where-Object { $_ -and ([string](Get-SIInstallProp $_ 'Scope')).TrimEnd('/') -ieq $kvId.TrimEnd('/') -and [string](Get-SIInstallProp $_ 'Description') -eq $Mark }) }
        try { $marked = @(& $read) }
        catch {
            $why = 'whether the temporary "{0}" is still on the vault could not be read ({1})' -f $name, $_.Exception.Message
            Write-SIInstallConsole -Ctx $Ctx -Text ('{0}. Run the install command again, or look in the Access control (IAM) of {1}.' -f $why, $kvId) -Color Yellow
            return $why
        }
        $isMine = { param($a) $me -and [string](Get-SIInstallProp $a 'ObjectType') -eq 'User' -and [string](Get-SIInstallProp $a 'ObjectId') -ieq $me }
        $other = @($marked | Where-Object { -not (& $isMine $_) }); $marked = @($marked | Where-Object { & $isMine $_ })
        if ($other.Count) { Write-SIInstallConsole -Ctx $Ctx -Text ('"{0}" on the install''s Key Vault was given by setup to somebody else too ({1}). It stays; no longer needed after the install.' -f $name, (@($other | ForEach-Object { '{0} {1}' -f (Get-SIInstallProp $_ 'ObjectType'), (Get-SIInstallProp $_ 'ObjectId') }) -join ', ')) -Color Yellow }
        # the person's own right that setup did not give (there before the install, or on a wider place) stays: named, never removed
        $own = @($held.All | Where-Object { (& $isMine $_) -and -not (([string](Get-SIInstallProp $_ 'Scope')).TrimEnd('/') -ieq $kvId.TrimEnd('/') -and [string](Get-SIInstallProp $_ 'Description') -eq $Mark) })
        if ($own.Count) { Write-SIInstallConsole -Ctx $Ctx -Text ('Your own "{0}" on {1} was not given by setup, so it stays. If you do not need it any more, remove it there in Access control (IAM).' -f $name, (@($own | ForEach-Object { [string](Get-SIInstallProp $_ 'Scope') } | Select-Object -Unique) -join ', ')) -Color Yellow }
        if (-not $marked.Count) { $f[$Fact] = $null; return '' }
        $why = ''
        try {
            foreach ($m in $marked) { $null = Invoke-SIInstallAz -Ctx $Ctx -Command 'Remove-SIRoleAssignment' -Arguments ([ordered]@{ RoleAssignmentId = [string](Get-SIInstallProp $m 'RoleAssignmentId'); ObjectId = [string](Get-SIInstallProp $m 'ObjectId'); Scope = $kvId; RoleDefinitionName = $name }) }
            if (@(& $read | Where-Object { & $isMine $_ }).Count) { $why = 'it is still assigned after the removal' }
        } catch { $why = $_.Exception.Message }
        $whose = 'Your "{0}"' -f $name
        if (-not $why) {
            $f[$Fact] = $null
            Write-SIInstallConsole -Ctx $Ctx -Text ('{0} on the install''s Key Vault, given for {1}, was removed again (read back).' -f $whose, $For) -Color Green
            return ''
        }
        Write-SIInstallConsole -Ctx $Ctx -Text ('{0} on the install''s Key Vault ({1}) could not be removed: {2}. Remove it in the vault''s Access control (IAM), or run the install command again.' -f $whose, $kvId, $why) -Color Yellow
        return $why
    } catch { return [string]$_.Exception.Message }
}

function Invoke-SIInstallAz {
    <# An Az cmdlet through the seam. An error the call was told to swallow (-ErrorAction SilentlyContinue) is still SHOWN
       and logged (operator 2026-10-04: "let me get detailed error messages instead of stealing them"); the result is
       unchanged, so a check that expects "not found" still works. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Command, [System.Collections.IDictionary]$Arguments = @{})
    $before = $global:Error.Count
    try { $out = & $Ctx.Seams.Az $Command $Arguments }
    catch {
        # a resource group that is not there yet is an answer, not an error: its one line is written already
        if ($Command -eq 'Get-SIAzResourceGroup' -and (Test-SISetupNotFoundError -Text "$($_.Exception.Message)" -ErrorId "$($_.FullyQualifiedErrorId)")) { throw }
        # a step may catch this itself and carry on -- the reason is shown and logged here first, then rethrown as before
        Write-SIInstallErrorDetail -Ctx $Ctx -Record $_ -Context ('{0} (failed)' -f $Command) -Quiet
        throw
    }
    $new = $global:Error.Count - $before
    if ($new -gt 0) {
        foreach ($er in @($global:Error[0..([Math]::Min($new, 5) - 1)])) {
            # finding H: a create-if-missing probe ("does it exist yet?") EXPECTS not-found -- one info line, no error block
            if ($er -is [System.Management.Automation.ErrorRecord] -and [string]$er.FullyQualifiedErrorId -like 'SIAzRestNotFound*') {
                Write-SIInstallConsole -Ctx $Ctx -Text ('      [INFO] {0}' -f $er.Exception.Message) -Color 'DarkGray'
                continue
            }
            Write-SIInstallErrorDetail -Ctx $Ctx -Record $er -Context ('{0} (continued)' -f $Command) -Quiet
        }
    }
    $out
}

function Get-SIInstallErrorText {
    <# PURE-ish. Everything an error says, as lines: the message chain, Azure's own error body (code, message, and for a
       policy denial the policy assignment / definition names), the command and the script position. Redacted. #>
    param([AllowNull()]$Record, [string]$Context)
    $lines = New-Object System.Collections.Generic.List[string]
    if ($Context) { $lines.Add("context  : $Context") }
    $ex = if ($Record -is [System.Management.Automation.ErrorRecord]) { $Record.Exception } elseif ($Record -is [Exception]) { $Record } else { $null }
    $depth = 0
    while ($ex -and $depth -lt 6) {
        $lines.Add(('{0}: {1}' -f $(if ($depth) { 'inner    ' } else { 'error    ' }), ('[{0}] {1}' -f $ex.GetType().Name, $ex.Message)))
        $ex = $ex.InnerException; $depth++
    }
    if ($Record -is [System.Management.Automation.ErrorRecord]) {
        $body = if ($Record.ErrorDetails) { [string]$Record.ErrorDetails.Message } else { '' }
        if ($body) {
            $json = $null; try { $json = $body | ConvertFrom-Json -ErrorAction Stop } catch { }
            $e = if ($json -and $json.PSObject.Properties['error']) { $json.error } else { $json }
            if ($e -and $e.PSObject.Properties['code']) {
                $lines.Add(('azure    : {0} -- {1}' -f $e.code, $e.message))
                foreach ($ai in @($e.additionalInfo)) {
                    if ($ai -and $ai.PSObject.Properties['info'] -and $ai.info) {
                        $i = $ai.info
                        $pn = @('policyAssignmentDisplayName', 'policyAssignmentName', 'policyDefinitionDisplayName', 'policyDefinitionName', 'policySetDefinitionDisplayName', 'policyAssignmentScope') |
                            Where-Object { $i.PSObject.Properties[$_] -and $i.$_ } | ForEach-Object { '{0}={1}' -f $_, $i.$_ }
                        if ($pn) { $lines.Add('policy   : ' + ($pn -join '; ')) }
                    }
                }
                foreach ($d in @($e.details)) { if ($d -and $d.PSObject.Properties['code']) { $lines.Add(('detail   : {0} -- {1}' -f $d.code, $d.message)) } }
            } else { $lines.Add('body     : ' + ($body -replace '\s+', ' ')) }
        }
        if ($Record.InvocationInfo -and $Record.InvocationInfo.MyCommand) { $lines.Add('command  : ' + $Record.InvocationInfo.MyCommand.Name) }
        if ($Record.InvocationInfo -and $Record.InvocationInfo.ScriptName) {
            $lines.Add(('at       : {0}:{1}' -f (Split-Path -Leaf $Record.InvocationInfo.ScriptName), $Record.InvocationInfo.ScriptLineNumber))
        }
        if ($Record.ScriptStackTrace) { foreach ($s in @(($Record.ScriptStackTrace -split "`n") | Select-Object -First 6)) { $lines.Add('stack    : ' + $s.Trim()) } }
    }
    @($lines | ForEach-Object { Protect-SIInstallText $_ })
}

function Write-SIInstallErrorDetail {
    <# Shows an error in full on the console (red for a failed step, grey for a swallowed call with -Quiet) and appends it
       to install-errors.log in the state folder. Never throws. #>
    param([Parameter(Mandatory)]$Ctx, [AllowNull()]$Record, [string]$Context, [switch]$Quiet)
    try {
        $text = @(Get-SIInstallErrorText -Record $Record -Context $Context)
        if (-not $text.Count) { return }
        foreach ($l in $text) { Write-SIInstallConsole -Ctx $Ctx -Text ('            ' + $l) -Color $(if ($Quiet) { 'DarkGray' } else { 'Red' }) }
        if ($Ctx.StateDirectory) {
            if (-not (Test-Path -LiteralPath $Ctx.StateDirectory)) { New-Item -ItemType Directory -Force -Path $Ctx.StateDirectory | Out-Null }
            $stamp = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
            Add-Content -LiteralPath (Join-Path $Ctx.StateDirectory 'install-errors.log') -Value (@("--- $stamp") + $text) -Encoding UTF8
        }
    } catch { }
}

function Invoke-SIInstallPrivateDataGate {
    <#
        #866 (owner 2026-10-21: "we will not allow fw option or exceptions, then we must wait until you are ready"): a data
        resource of a private install is CREATED private; RIGHT AFTER it, its private endpoint(s) and zone(s) are made, and
        its names must resolve to their private addresses FROM THIS MACHINE before anything reads or writes it. When they
        do not yet (the machine asks the hub's DNS resolver), the install STOPS with one customer action -- the exact A
        records for the hub -- and the install command continues from this step (it makes nothing twice and checks again).
        Returns @{ Message; Lines } when it passes; throws the install failure when it does not.
          $Ctx.Seams.Resolve { param([string]$Name) } -> addresses (optional; default the system resolver -- tests pass a fake)
    #>
    param([Parameter(Mandatory)]$Ctx, [string]$KeyVaultId = '', [string]$StorageAccountId = '', [string]$SqlServerId = '', [string]$What = 'the resource')
    $v = $Ctx.Values; $n = $Ctx.Names
    $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f [string]$v['subscriptionId'], $n.ResourceGroup
    $target = Get-SIInstallPrivateNetworkTarget -Values $v -ResourceGroupId $rgId
    $loc = if ([string]$Ctx.Facts['vnetLocation']) { [string]$Ctx.Facts['vnetLocation'] } else { [string]$v['location'] }
    $a = [ordered]@{ Target = $target; Location = $loc; EndpointsSubnetId = [string]$Ctx.Facts['endpointsSubnetId']; KeyVaultId = $KeyVaultId; StorageAccountId = $StorageAccountId; SqlServerId = $SqlServerId }
    if ($Ctx.Seams -and $Ctx.Seams.Contains('Resolve') -and $Ctx.Seams['Resolve'] -is [scriptblock]) { $a['Resolve'] = $Ctx.Seams['Resolve'] }
    $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIPrivateNetworkDataEndpoints' -Arguments $a
    if (-not $r.Ok) {
        throw (New-SIInstallFailure -Message ('Private network: the private endpoints of {0} could not be made: {1}. Nothing reads or writes it until they are there.' -f $What, $r.Error) `
            -ActionText 'Fix the cause (the line above), then run the install command again: it continues from this step.' -Command $Ctx.ResumeCommand)
    }
    $lines = @($r.Value.Lines)
    if (-not $r.Value.EndpointsOk) {
        throw (New-SIInstallFailure -Message ('Private network: the private endpoints of {0} are not all in place -- {1}' -f $What, (@($lines | Select-Object -First 12) -join '; ')) `
            -ActionText 'Run the install command again: it continues from this step (what is there is kept).' -Command $Ctx.ResumeCommand -Detail @{ lines = $lines; handOff = @($r.Value.HandOff) })
    }
    if (-not $r.Value.Gate.Ok) {
        foreach ($l in $lines) { Write-SIInstallConsole -Ctx $Ctx -Text $l -Color Yellow }
        $recs = @($r.Value.Gate.Records | ForEach-Object { '{0}  A  {1}   (zone {2}, name {3})' -f $_.Fqdn, $_.Ip, $_.Zone, $_.Name })
        throw (New-SIInstallFailure -Message ('Private network: {0} {1} created private, with private endpoints -- but this machine does not resolve their names to the private addresses yet ({2}). The install waits here: nothing reads or writes them before it can.' -f $What, $(if ($What -like '* and *') { 'are' } else { 'is' }), (@($r.Value.Gate.Failed) -join ', ')) `
            -ActionText ('Ask your network team to add these DNS records where your network resolves (your hub''s private DNS zones of these names, or your DNS resolver), then run the install command again: it checks again from this machine and continues. ' + ($recs -join '; ')) `
            -Command $Ctx.ResumeCommand -Detail @{ lines = $lines; records = $recs })
    }
    @{ Message = ('Private network: {0} reached through private endpoints only (created with no public access); this machine resolves {1} to the private addresses.' -f $What, (@($r.Value.Gate.Names) -join ', ')); Lines = $lines }
}

function Invoke-SIInstallArmTry {
    <# #521: an ARM call through the Az seam that may fail without failing the step (a probe, a best-effort start): the
       error is shown and logged by Invoke-SIInstallAz; here it becomes @{ Ok = $false; Error = <message> }. Every call
       is pinned to the install's subscription. Returns @{ Ok; Value; Error }. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Command, [System.Collections.IDictionary]$Arguments = @{})
    $a = [ordered]@{}; foreach ($k in $Arguments.Keys) { $a[$k] = $Arguments[$k] }
    # ... when the function TAKES a subscription: one that is given a full scope instead (Test-SIRoleAssignmentPresent) has
    # no such parameter, and handing it one made the call fail before it ran -- the end-of-install check of the updater's
    # right then never happened (the rehearsal of 2026-10-12). A command that is not there (a test's seam) gets it as before.
    $takesSub = $true
    $cmdInfo = Get-Command -Name $Command -ErrorAction SilentlyContinue
    if ($cmdInfo -and $cmdInfo.Parameters -and -not $cmdInfo.Parameters.ContainsKey('SubscriptionId')) { $takesSub = $false }
    if ($takesSub -and -not $a.Contains('SubscriptionId') -and $Ctx.Values['subscriptionId']) { $a['SubscriptionId'] = [string]$Ctx.Values['subscriptionId'] }
    try { $v = Invoke-SIInstallAz -Ctx $Ctx -Command $Command -Arguments $a; return [pscustomobject]@{ Ok = $true; Value = $v; Error = '' } }
    catch { return [pscustomobject]@{ Ok = $false; Value = $null; Error = [string]$_.Exception.Message } }
}

function Get-SIInstallJobNames {
    <# The names of the Container Apps jobs in -ResourceGroup (Get-SIContainerAppJobList over ARM); none readable = @(). #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$ResourceGroup)
    $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJobList' -Arguments ([ordered]@{ ResourceGroupName = $ResourceGroup })
    # unrolled (callers take @( ... )): a leading comma would hand them ONE nested array, and -contains would never match
    @($r.Value) | Where-Object { $_ } | ForEach-Object { [string](Get-SIInstallProp $_ 'name') } | Where-Object { $_ }
}

function Get-SIInstallRefusalWords {
    <# PURE. Why an Azure call did not work, in our own words with Azure's status and code only (never its text, which can name
       people, ids and other resources; the whole error is in the install log). '' for no error. #>
    param([AllowNull()][AllowEmptyString()][string]$ErrorText)
    if ([string]::IsNullOrWhiteSpace($ErrorText)) { return '' }
    $status = [regex]::Match($ErrorText, '(?i)\bHTTP(?: Status)?:?\s*([1-5]\d\d)\b(?:\s*\(([A-Za-z]{3,60})\))?')
    $code = [regex]::Match($ErrorText, '"code"\s*:\s*"([A-Za-z][A-Za-z0-9_.-]{2,79})"').Groups[1].Value
    if (-not $code) { $code = $status.Groups[2].Value }
    $said = @(@($status.Groups[1].Value, $code) | Where-Object { $_ }) -join ' '
    if ($said) { 'Azure answered {0}' -f $said } else { 'Azure did not do it; the reason is in the install log' }
}

function Set-SIInstallImageMarks {
    <#
        THE LABELS OF THE IMAGES, at the end of every run (Pro and Community, a resume and a re-run too): every app and job of the
        install that runs a SecurityInsight image gets invardia-image and invardia-code-version, and they are read back. The
        shared image update takes only what carries them (Invoke-SIImageUpdateJobEnsure), so without them a new install's web app,
        MCP server, updater, image check and index build waited for the next SecurityInsight update.
        One list and one rule, the updater's own (SI-ImageUpdateJob.ps1): Get-SIImageUpdateResources, the version from
        Resolve-SIImageUpdateCodeVersions -- the image's own release tag, else the label its creator wrote with the image; no
        version of this package or of the install's record is handed to it, so a label is never a guess and an image of another
        version keeps its own. Written by Merge: every other tag stays.
        Never throws and never fails the install. -WhatIf: said, nothing written. Returns @{ Missing (names); Why }.
    #>
    param([Parameter(Mandatory)]$Ctx, [switch]$WhatIf, [int]$Tries = 3)
    $ans = { param($m, $w) [pscustomobject]@{ Missing = @($m); Why = [string]$w } }
    try {
        $lib = [IO.Path]::Combine($Ctx.SIRoot, 'setup', '_shared', 'SI-ImageUpdateJob.ps1')
        if (-not (Get-Command -Name Get-SIImageUpdateTagPlan -ErrorAction SilentlyContinue)) { if (-not (Test-Path -LiteralPath $lib)) { return (& $ans @() '') }; . $lib }
        $n = Get-SIImageUpdateJobNames; $rg = [string]$Ctx.Names.ResourceGroup
        $rgPath = '/subscriptions/{0}/resourceGroups/{1}' -f [string]$Ctx.Values['subscriptionId'], $rg
        $reg = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerRegistry' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = [string]$Ctx.Names.Acr })
        $login = [string](Get-SIInstallProp $reg.Value 'loginServer'); if (-not $login) { $login = [string](Get-SIInstallProp (Get-SIInstallProp $reg.Value 'properties') 'loginServer') }
        if (-not $login) { $login = '{0}.azurecr.io' -f ([string]$Ctx.Names.Acr).ToLowerInvariant() }
        $refused = @{}; $res = @(); $plan = @()
        for ($t = 0; ; $t++) {
            $jobs = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJobList' -Arguments ([ordered]@{ ResourceGroupName = $rg })
            $apps = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Path = ('{0}/providers/Microsoft.App/containerApps' -f $rgPath); ApiVersion = $n.AppApi; List = $true })
            if (-not $jobs.Ok -or -not $apps.Ok) { return (& $ans @('the apps and jobs of the install') $(if (-not $jobs.Ok) { $jobs.Error } else { $apps.Error })) }
            $res = @(Resolve-SIImageUpdateCodeVersions -Resources @(Get-SIImageUpdateResources -Jobs @($jobs.Value) -Apps @($apps.Value) -LoginServer $login))
            $plan = @(Get-SIImageUpdateTagPlan -Resources $res)
            $open = @($plan | Where-Object { -not $refused.ContainsKey($_.Name) })
            if (-not $open.Count -or $t -ge $Tries) { break }
            if ($WhatIf) { Write-SIInstallConsole -Ctx $Ctx -Text ('   What if: write the image labels of {0}' -f (@($open | ForEach-Object { $_.Name }) -join ', ')) -Color 'DarkGray'; return (& $ans @() '') }
            foreach ($p in $open) {
                $w = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Invoke-SIArm' -Arguments ([ordered]@{ Method = 'PATCH'; Path = ($p.Id + '/providers/Microsoft.Resources/tags/default'); ApiVersion = $n.TagsApi; Body = (New-SITagMergeBody -Tags $p.Tags) })
                if (-not $w.Ok) { $refused[$p.Name] = $w.Error }
            }
            # read back by the next round's lists: Azure can show a new tag a moment later
            & $Ctx.Seams.Sleep 5
        }
        $missing = @(@($plan | ForEach-Object { $_.Name }) + @($res | Where-Object { -not $_.CodeVersion } | ForEach-Object { $_.Name }) | Sort-Object -Unique)
        & $ans $missing $(if ($refused.Count) { @($refused.Values)[0] } else { '' })
    } catch { & $ans @('the apps and jobs of the install') ([string]$_.Exception.Message) }
}

function Invoke-SIInstallGraph {
    param([Parameter(Mandatory)]$Ctx, [string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body)
    # the token is asked for on EVERY call (the sign-in keeps it until shortly before it expires): one kept for the whole
    # run went stale on an install that took hours, and every later directory call was refused
    & $Ctx.Seams.Graph $Method $Uri $Body ([string](& $Ctx.Seams.Token 'https://graph.microsoft.com'))
}

function Invoke-SIInstallSql {
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database, [Parameter(Mandatory)][string]$Query, [ValidateSet('scalar', 'nonquery')][string]$Mode = 'scalar')
    # #564: this machine may reach the database (the install-owned AllowSetupHost rule, at the CURRENT public address)
    Open-SIInstallSqlHostWindow -Ctx $Ctx
    if ($null -eq $script:SIInstallKnownTriggers) { $script:SIInstallKnownTriggers = @(Get-SIAdminTableTriggers -SIRoot (Split-Path -Parent (Split-Path -Parent $PSScriptRoot))) }
    $Query = Get-SIAdminWriteSql -Query $Query -Known $script:SIInstallKnownTriggers   # the product's own triggers only
    # A firewall rule set a moment ago, or a server whose administrator just changed, refuses the sign-in for a short
    # while: ONLY "Login failed" / 18456 / 40615 is waited for (6 x 20 s, a new token each time); anything else -- a
    # wrong statement, a database that is not there -- is thrown at once.
    $out = $null
    for ($try = 0; ; $try++) {
        $tok = [string](& $Ctx.Seams.Token 'https://database.windows.net/' ($try -gt 0))
        try { $out = & $Ctx.Seams.Sql $Server $Database $Query $Mode $tok; break }
        catch {
            if ($try -ge 6 -or -not (Test-SISqlNotYetAnswer -Text ([string]$_.Exception.Message))) { throw }
            Write-SIInstallConsole -Ctx $Ctx -Text ('      the database {0} does not accept this sign-in yet -- waiting 20 s and trying again ({1}/6)' -f $Database, ($try + 1)) -Color 'DarkGray'
            & $Ctx.Seams.Sleep 20
        }
    }
    $out
}

function Get-SIInstallForeignTriggerText {
    <# '' or what stands in these databases in the place of a table of the product: it would be written as the one who installs. A
       trigger that is not the product's doesn't stop the install: it doesn't run with what is written here (Get-SIAdminWriteSql);
       it is said, and written in the change log. A new database has none. Throws when it can't be read. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string[]]$Databases)
    $known = @(Get-SIAdminTableTriggers -SIRoot (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)))
    foreach ($db in $Databases) {
        try { $null = Invoke-SIInstallSql -Ctx $Ctx -Server (Get-SIInstallSqlFqdn -Ctx $Ctx) -Database $db -Mode 'scalar' -Query (Get-SIAdminTableCheckSql -Known $known) }
        catch { if ($_.Exception.Message -match 'not part of SecurityInsight') { return ('{0}: {1}' -f $db, ($_.Exception.GetBaseException().Message -split "`n")[0].Trim().TrimEnd('.')) }; throw }
        $srvOf = Get-SIInstallSqlFqdn -Ctx $Ctx
        foreach ($l in @(Write-SIAdminPausedNote -Known $known -Database $db -Read { param($s) Invoke-SIInstallSql -Ctx $Ctx -Server $srvOf -Database $db -Mode 'scalar' -Query $s } `
                    -Write { param($s) Invoke-SIInstallSql -Ctx $Ctx -Server $srvOf -Database $script:SIInstallProDatabase -Mode 'nonquery' -Query $s })) { Write-SIInstallConsole -Ctx $Ctx -Text ('      {0}: {1}' -f $db, $l) -Color 'Yellow' }
    }
    ''
}

function Assert-SIInstallNoForeignTrigger {
    <# Before the first change of a step that writes the databases: the install stops there, with the name and what to do. Looked at
       once in a run. A database that does not answer is no such finding: the step's own calls wait for it, or say it. #>
    param([Parameter(Mandatory)]$Ctx)
    if ($Ctx.Cache -and $Ctx.Cache['foreignTriggersLooked']) { return }
    $__siTrgCtx = $Ctx; $script:SIInstallTriggerText = ''
    try {
        Use-SIInstallUserSqlToken -Ctx $Ctx -Action {
            # a server whose administrator was set moments ago does not let the sign-in in yet (as Invoke-SIInstallSqlScriptAfterAdmin)
            $script:SIInstallTriggerText = [string](Invoke-SISqlLoginRetry -Action { Get-SIInstallForeignTriggerText -Ctx $__siTrgCtx -Databases $script:SIInstallProDatabase, $script:SIInstallLedgerDatabase } `
                    -AdminSetAt $__siTrgCtx.Facts['sqlAdminSetAt'] -Now $__siTrgCtx.Seams.Now -Sleep $__siTrgCtx.Seams.Sleep -Print { param([string]$Text) Write-SIInstallConsole -Ctx $__siTrgCtx -Text $Text -Color 'DarkYellow' })
        }
    } catch { Write-SIInstallConsole -Ctx $Ctx -Text ('      the databases could not be looked at before this step ({0})' -f ($_.Exception.Message -split "`n")[0]) -Color 'Yellow'; return }
    $text = $script:SIInstallTriggerText; $script:SIInstallTriggerText = $null
    if ($text) { throw (New-SIInstallFailure -Message ('The install stopped before it changed the databases. {0}.' -f $text) -ActionText 'Remove what is named there, then run the install command again: it continues from this step.' -Command $Ctx.ResumeCommand) }
    if ($Ctx.Cache) { $Ctx.Cache['foreignTriggersLooked'] = $true }
}

$script:SIInstallSqlHostRule = 'AllowSetupHost'

function Get-SIInstallSqlHostPortalText {
    <# PURE apart from reading $Ctx. Where a person finds the install's SQL firewall rule in the Azure portal. #>
    param([Parameter(Mandatory)]$Ctx)
    'Azure portal: SQL servers > {0} > Security > Networking > Firewall rules > {1}' -f [string]$Ctx.Names.SqlServer, $script:SIInstallSqlHostRule
}

function Open-SIInstallSqlHostWindow {
    <#
        #564 (PIM's install at customer I, 2026-10-10): the Pro database is reached FROM THIS MACHINE (the schema, the contained users,
        the templates, the settings, the web app's and the updater's grants). The install OWNS one firewall rule for it,
        AllowSetupHost, set to this machine's CURRENT public address -- on a resume from another network it moves there --
        and read back. Once per run (cached); the end of the run closes it (Close-SIInstallSqlHostWindow). Never throws: a
        machine whose address cannot be learned (or Azure Cloud Shell, which "Allow Azure services" covers) goes on, and a
        SQL step that cannot connect says how to add the rule in the portal.
          $Ctx.Seams.PublicIp { } -> 'a.b.c.d'   (default: an HTTPS "what is my address" answer; tests pass a fake)
    #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        if (-not $Ctx.Facts -or -not [string]$Ctx.Facts['sqlServerId'] -or -not $Ctx.Names -or -not [string]$Ctx.Names.SqlServer) { return }
        if ($Ctx.Cache.Contains('sqlHostWindow')) { return }
        # #866 (owner: "we will not allow fw option or exceptions"): a PRIVATE install's database gets no firewall rule --
        # this machine reaches it through its private endpoint (checked by the DNS gate before any statement)
        if ($Ctx.Values -and [bool]$Ctx.Values['privateNetwork']) { return }
        $Ctx.Cache['sqlHostWindow'] = ''
        $seam = $null; if ($Ctx.Seams -and $Ctx.Seams.Contains('PublicIp')) { $seam = $Ctx.Seams['PublicIp'] }
        if (-not ($seam -is [scriptblock])) { return }
        $ip = ([string](& $seam)).Trim()
        if ($ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
            Write-SIInstallConsole -Ctx $Ctx -Text ('      [INFO] this machine''s public address could not be learned: no {0} rule is set (Azure Cloud Shell needs none). If a database step cannot connect: {1} > Add your client IPv4 address.' -f $script:SIInstallSqlHostRule, (Get-SIInstallSqlHostPortalText -Ctx $Ctx)) -Color 'DarkGray'
            return
        }
        $a = [ordered]@{ ResourceGroupName = [string]$Ctx.Names.ResourceGroup; ServerName = [string]$Ctx.Names.SqlServer; Name = $script:SIInstallSqlHostRule; StartIpAddress = $ip; EndIpAddress = $ip }
        $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Set-SISqlFirewallRule' -Arguments $a
        if (-not $r.Ok) {
            Write-SIInstallConsole -Ctx $Ctx -Text ('      [WARN] the {0} rule for {1} could not be set: {2} -- {3}' -f $script:SIInstallSqlHostRule, $ip, $r.Error, (Get-SIInstallSqlHostPortalText -Ctx $Ctx)) -Color 'Yellow'
            return
        }
        # read back: the rule Azure has is the one for THIS address
        $back = (Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SISqlFirewallRule' -Arguments ([ordered]@{ ResourceGroupName = $a.ResourceGroupName; ServerName = $a.ServerName; Name = $a.Name })).Value
        $have = [string](Get-SIInstallProp (Get-SIInstallProp $back 'properties') 'startIpAddress')
        if ($have -and $have -ne $ip) { Write-SIInstallConsole -Ctx $Ctx -Text ('      [WARN] the {0} rule reads back {1}, not {2}' -f $script:SIInstallSqlHostRule, $have, $ip) -Color 'Yellow' }
        $Ctx.Cache['sqlHostWindow'] = $ip
        $Ctx.Facts['sqlHostWindowIp'] = $ip
        Send-SIInstallProgress -Ctx $Ctx -Message ('database firewall rule {0} opened for this machine ({1}) for the install''s database steps' -f $script:SIInstallSqlHostRule, $ip)
    } catch { }
}

function Close-SIInstallSqlHostWindow {
    <#
        #564: closes the install's AllowSetupHost rule at the end of the run (success or a failed step; a resume opens it
        again for its own address). A close that fails is a WARNING with the portal path -- never a failed install.
        Returns $true when the rule is gone or was never opened.
    #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        if (-not $Ctx.Facts -or -not [string]$Ctx.Facts['sqlHostWindowIp']) { return $true }
        $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Remove-SISqlFirewallRule' -Arguments ([ordered]@{ ResourceGroupName = [string]$Ctx.Names.ResourceGroup; ServerName = [string]$Ctx.Names.SqlServer; Name = $script:SIInstallSqlHostRule })
        if ($r.Ok) {
            $Ctx.Facts.Remove('sqlHostWindowIp'); if ($Ctx.Cache.Contains('sqlHostWindow')) { $Ctx.Cache.Remove('sqlHostWindow') }
            return $true
        }
        $null = Send-SIInstallEvent -Ctx $Ctx -StepId 'pro-sql' -State 'warning' -Message ('The install''s database firewall rule {0} ({1}) could not be removed: {2}' -f $script:SIInstallSqlHostRule, $Ctx.Facts['sqlHostWindowIp'], $r.Error) `
            -Action ([ordered]@{ text = ('Delete it by hand -- {0} > Delete -- or run the install command again (it closes the rule at its end):' -f (Get-SIInstallSqlHostPortalText -Ctx $Ctx)); command = $Ctx.ResumeCommand })
        return $false
    } catch { return $false }
}

function Close-SIInstallDatabaseAccess {
    <#
        THE END OF A RUN, finished or stopped at a failed step: what the install opened on the database server for its own
        steps is closed again -- the admin group is the server's administrator again (an install that ran as an
        application was the administrator itself for its database steps; Complete-SIInstallSqlAdmin, Pro only), and the
        install's firewall rule for this machine is removed. Each is a WARNING when it fails, never a failed install.
        Returns $true when both are done. Never throws.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $ok = $true
    try { if (Get-Command -Name Complete-SIInstallSqlAdmin -ErrorAction SilentlyContinue) { if (-not (Complete-SIInstallSqlAdmin -Ctx $Ctx)) { $ok = $false } } } catch { $ok = $false }
    # The hand-back above never takes the Invardia Support app's read-only database user away (made before it, by the Support
    # access step: the just-in-time support grant, SECAUDIT-1a -- never db_owner, never the admin group). Now the server's
    # administrator is read back (the admin group, recorded as a group), and where it can be PROVEN -- an install that
    # ran as the Support app, which is no longer the administrator now -- it signs in to the product databases once
    # and says who it is there: its own user, read-only (before the firewall rule for this machine is removed).
    try {
        if (Get-Command -Name Confirm-SIInstallSupportAppSignIn -ErrorAction SilentlyContinue) {
            $proof = Confirm-SIInstallSupportAppSignIn -Ctx $Ctx
            if ($proof) {
                $act = $null
                if (-not $proof.Proven) { $act = [ordered]@{ text = 'Run in this install''s folder as an administrator of the database server (it changes nothing that is already right; it never gives standing admin):'; command = (Get-SIInstallSupportAppDatabaseCommand -Ctx $Ctx) } }
                $null = Send-SIInstallEvent -Ctx $Ctx -StepId 'support-app-access' -State $(if ($proof.Proven) { 'ok' } else { 'warning' }) -Message ([string]$proof.Text) -Action $act
            }
        }
    } catch { }
    if (-not (Close-SIInstallSqlHostWindow -Ctx $Ctx)) { $ok = $false }
    $ok
}

function Invoke-SIInstallScript {
    <# A product script through the seam, by its path under the SecurityInsight folder. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$RelativePath, [System.Collections.IDictionary]$Arguments = @{})
    $path = [IO.Path]::Combine($Ctx.SIRoot, ($RelativePath -replace '[\\/]', [IO.Path]::DirectorySeparatorChar))
    $r = & $Ctx.Seams.Script $path $Arguments
    $Ctx.ScriptLog.Add([pscustomobject]@{ Script = (Split-Path -Leaf $path); ExitCode = $r.ExitCode; Error = $r.Error })
    $r
}

function Set-SIInstallJobsAwaitLicence {
    <#
        Framework INSTALL-1: a Pro install without a licence runs NOTHING. Every scheduled job of the install's resource group
        is parked through ARM PATCH (ConvertTo-SIAwaitLicenceJobPatch: Manual, its schedule remembered, marked
        si-awaits-licence) -- the updater switches them back on once the licence is assigned (Resume-SIAwaitingLicenceJobs).
        The updater job is created later and keeps its schedule (it is what picks the licence up). Returns the parked names;
        a refused PATCH fails the step (a job that would run without a licence is not left behind).
    #>
    param([Parameter(Mandatory)]$Ctx)
    $rg = $Ctx.Names.ResourceGroup
    $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Get-SIContainerAppJobList' -Arguments ([ordered]@{ ResourceGroupName = $rg })
    $updater = Get-SISetupComponentName -Names $Ctx.Names -Key UpdaterJob
    $parked = New-Object System.Collections.Generic.List[string]
    foreach ($j in @(@($r.Value) | Where-Object { $_ })) {
        $name = [string](Get-SIInstallProp $j 'name')
        if (-not $name -or $name -eq $updater) { continue }
        $body = ConvertTo-SIAwaitLicenceJobPatch -Job $j
        if ($null -eq $body) { continue }
        $id = [string](Get-SIInstallProp $j 'id')
        if (-not $id) { $id = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs/{2}' -f [string]$Ctx.Values['subscriptionId'], $rg, $name }
        $resp = Invoke-SIInstallAz -Ctx $Ctx -Command 'Invoke-SIAzRestMethod' -Arguments ([ordered]@{ Method = 'PATCH'; Path = ($id + '?api-version=' + $script:SIAppArmApi); Payload = (ConvertTo-Json -InputObject $body -Depth 8 -Compress) })
        $code = [int](Get-SIInstallProp $resp 'StatusCode')
        if ($code -ge 300) {
            throw (New-SIInstallFailure -Message ('The job {0} could not be paused until the licence (HTTP {1}).' -f $name, $code) -ActionText 'Run the install command again: it pauses the jobs again before anything runs.' -Command $Ctx.ResumeCommand)
        }
        $parked.Add($name)
    }
    , $parked.ToArray()
}

function Write-SIInstallConsole {
    param([Parameter(Mandatory)]$Ctx, [string]$Text, [string]$Color)
    try { & $Ctx.Seams.Print $Text $Color } catch { }
}

# ---------------------------------------------------------------------------------------------------------------
# State file and events
# ---------------------------------------------------------------------------------------------------------------
function Get-SIInstallStateRoot {
    <# The folder that holds the installs' state folders: ~/clouddrive/invardia (Cloud Shell keeps clouddrive between sessions). #>
    $home_ = if ($HOME) { $HOME } else { [Environment]::GetFolderPath('UserProfile') }
    [IO.Path]::Combine($home_, 'clouddrive', 'invardia')
}

function Get-SIInstallStateDirectory {
    <#
        PURE. The state folder's path: -StatePath, else ~/clouddrive/invardia/<installId>.<tenant id>.<subscription id> -- one
        per tenant and subscription. Without the two ids: ~/clouddrive/invardia/<installId>, the folder of releases before
        3.1.115. WHICH folder a run uses is decided by Resolve-SIInstallStateFolder.
    #>
    param([string]$StatePath, [Parameter(Mandatory)][string]$InstallId, [string]$TenantId, [string]$SubscriptionId)
    if ($StatePath) { return $StatePath }
    $leaf = $InstallId
    if ("$TenantId".Trim() -and "$SubscriptionId".Trim()) {
        $part = { param($x) ("$x".Trim().ToLowerInvariant() -replace '[^0-9a-z-]', '_') }
        $leaf = '{0}.{1}.{2}' -f $InstallId, (& $part $TenantId), (& $part $SubscriptionId)
    }
    [IO.Path]::Combine((Get-SIInstallStateRoot), $leaf)
}

function Get-SIInstallFolderOwner {
    <#
        Whose install a state folder holds, read from its files (nothing is written). Returns @{ Exists; HasConfig; TenantId;
        SubscriptionId (config.json's own); Tenants; Subscriptions (every id the two files name); Proven }.
          config.json  tenantId + subscriptionId
          state.json   tenantId + subscriptionId (written since 3.1.115); an older one: the subscription in the ids of the
                       resources the install made itself (never a workspace or network that may be somewhere else)
        Proven: the state itself names its subscription; there is no state; or an older state that names none was
        demonstrably written by the run that wrote config.json (config.json not written after that run started).
    #>
    param([Parameter(Mandatory)][string]$Directory)
    $o = @{ Exists = $false; HasConfig = $false; TenantId = ''; SubscriptionId = ''; Tenants = @(); Subscriptions = @(); Proven = $false }
    $norm = { param($x) "$x".Trim().ToLowerInvariant() }
    $cf = [IO.Path]::Combine($Directory, 'config.json'); $sf = [IO.Path]::Combine($Directory, 'state.json')
    $o.HasConfig = [IO.File]::Exists($cf); $hasState = [IO.File]::Exists($sf)
    $o.Exists = ($o.HasConfig -or $hasState)
    if (-not $o.Exists) { return $o }
    $tenants = @(); $subs = @()
    if ($o.HasConfig) {
        $c = $null; try { $c = [IO.File]::ReadAllText($cf) | ConvertFrom-Json } catch { $c = $null }
        $o.TenantId = & $norm (Get-SIInstallProp $c 'tenantId'); $o.SubscriptionId = & $norm (Get-SIInstallProp $c 'subscriptionId')
        $tenants += $o.TenantId; $subs += $o.SubscriptionId
    }
    if (-not $hasState) { $o.Proven = [bool]($o.TenantId -and $o.SubscriptionId) }
    else {
        $s = $null; try { $s = [IO.File]::ReadAllText($sf) | ConvertFrom-Json } catch { $s = $null }
        $stTenant = & $norm (Get-SIInstallProp $s 'tenantId'); $stSubs = @(& $norm (Get-SIInstallProp $s 'subscriptionId'))
        $facts = Get-SIInstallProp $s 'facts'
        foreach ($k in 'identityResourceId', 'keyVaultId', 'sqlServerId', 'containerEnvironmentId') {
            if ([string](Get-SIInstallProp $facts $k) -match '(?i)^/subscriptions/([0-9a-f-]{36})(/|$)') { $stSubs += $Matches[1].ToLowerInvariant() }
        }
        $stSubs += & $norm (Get-SIInstallProp (Get-SIInstallProp $s 'outputs') 'subscriptionId')
        $stSubs = @($stSubs | Where-Object { $_ })
        $tenants += $stTenant; $subs += $stSubs
        if ($stSubs.Count) { $o.Proven = $true }
        elseif ($s -and $o.TenantId -and $o.SubscriptionId) {
            try {
                $started = Get-SIInstallProp $s 'startedAt'
                if ($started -isnot [datetime]) { $started = [datetime]::Parse([string]$started, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind) }
                $cw = [IO.File]::GetLastWriteTimeUtc($cf)
                # two minutes: the file share's clock is not this machine's
                $o.Proven = ($cw -le [IO.File]::GetLastWriteTimeUtc($sf)) -and ($cw -le $started.ToUniversalTime().AddMinutes(2))
            } catch { $o.Proven = $false }
        }
    }
    $o.Tenants = @($tenants | Where-Object { $_ } | Select-Object -Unique)
    $o.Subscriptions = @($subs | Where-Object { $_ } | Select-Object -Unique)
    $o
}

function Test-SIInstallFolderOwner {
    <# PURE. Is the folder (-Owner: Get-SIInstallFolderOwner) this tenant's and subscription's install: 'same' | 'other' |
       'unknown'. One id that differs = 'other'; an id not given is not compared. #>
    param([Parameter(Mandatory)][hashtable]$Owner, [string]$TenantId, [string]$SubscriptionId)
    $t = "$TenantId".Trim().ToLowerInvariant(); $s = "$SubscriptionId".Trim().ToLowerInvariant()
    if ($t -and @($Owner.Tenants | Where-Object { $_ -ne $t }).Count) { return 'other' }
    if ($s -and @($Owner.Subscriptions | Where-Object { $_ -ne $s }).Count) { return 'other' }
    if ($Owner.Proven -and @($Owner.Subscriptions).Count) { return 'same' }
    'unknown'
}

function Get-SIInstallStoredInstalls {
    <# The installs of -InstallId with saved answers (config.json) in the default place, one per tenant and subscription:
       @{ Directory; TenantId; SubscriptionId }. The folder of an older release counts too; the install's own folder wins. #>
    param([Parameter(Mandatory)][string]$InstallId)
    $root = Get-SIInstallStateRoot
    $dirs = @()
    if ([IO.Directory]::Exists($root)) {
        $rx = '^' + [regex]::Escape($InstallId) + '\.[0-9a-f-]{36}\.[0-9a-f-]{36}$'
        $dirs = @([IO.Directory]::GetDirectories($root) | Where-Object { [IO.Path]::GetFileName($_) -match $rx } | Sort-Object)
    }
    $dirs += [IO.Path]::Combine($root, $InstallId)
    $seen = @{}
    foreach ($d in $dirs) {
        $w = Get-SIInstallFolderOwner -Directory $d
        if (-not $w.HasConfig -or -not $w.TenantId -or -not $w.SubscriptionId) { continue }
        $k = $w.TenantId + '|' + $w.SubscriptionId
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = $true
        [pscustomobject]@{ Directory = $d; TenantId = $w.TenantId; SubscriptionId = $w.SubscriptionId }
    }
}

function Get-SIInstallFolderGroup {
    <# The resource group of the install a state folder holds: @{ Names; Made }. Made: the install has made (or taken) it --
       state.json's resourceGroup (kept by every later run), or an older state's finished step. Names: that group; when no
       run recorded one, the names it can have (the answer, else the default ones). An empty Names = no install there. #>
    param([Parameter(Mandatory)][string]$Directory)
    $read = { param($f) $p = [IO.Path]::Combine($Directory, $f); if ([IO.File]::Exists($p)) { try { [IO.File]::ReadAllText($p) | ConvertFrom-Json } catch { $null } } }
    $c = & $read 'config.json'; $s = & $read 'state.json'
    if (-not $c -and -not $s) { return @{ Names = @(); Made = $false } }
    $facts = Get-SIInstallProp $s 'facts'
    $rec = "$(Get-SIInstallProp (Get-SIInstallProp $facts 'names') 'ResourceGroup')".Trim()
    $answer = "$(Get-SIInstallProp $c 'resourceGroup')".Trim(); $kept = "$(Get-SIInstallProp $s 'resourceGroup')".Trim()
    $earlier = @('community', 'pro' | ForEach-Object { Get-SIInstallEarlierDefaultResourceGroup -Edition $_ })
    $made = [bool]($kept -or @(Get-SIInstallProp $s 'completed') -contains 'resource-group' -or (Get-SIInstallProp $facts 'infra'))
    $names = if ($kept) { @($kept) } elseif ($made -and $rec) { @($rec) } elseif ($answer) { @($answer) } elseif ($rec) { @($rec) } elseif ($made) { $earlier } else { @('rg-si') + $earlier }
    @{ Names = @($names); Made = $made }
}

function Get-SIInstallOtherGroupText {
    <# '' = -ResourceGroup (one the person NAMED) is the saved install's own, or nothing is saved in -Directory; else why this
       run stops: one state folder holds one install, so a second one in the same subscription needs a name of its own.
       -Resume may still name another group for a saved install that has not made one yet. #>
    param([Parameter(Mandatory)][string]$Directory, [string]$ResourceGroup, [switch]$Resume)
    $want = "$ResourceGroup".Trim(); if (-not $want) { return '' }
    $g = Get-SIInstallFolderGroup -Directory $Directory
    if (-not @($g.Names).Count -or @($g.Names) -contains $want -or ($Resume -and -not $g.Made)) { return '' }
    'The install saved in {0} uses the resource group {1}, and this run names {2}. Nothing was changed. To run the saved install again, use -ResourceGroup ''{1}''. For a second install in this subscription, give it a name of its own with -InstallId ''<name>'' (and its own folder, when you use -StatePath).{3}' -f `
        $Directory, @($g.Names)[0], $want, $(if (-not $g.Made) { ' To change the resource group of the saved install, add -Resume.' } else { '' })
}

function Resolve-SIInstallStateFolder {
    <#
        WHICH state folder this install (tenant + subscription) uses. Another tenant's or subscription's folder is never read
        for this install and never written:
          -StatePath            exactly that folder; refused when it holds another tenant's or subscription's install
          the install's own     ~/clouddrive/invardia/<installId>.<tenant id>.<subscription id>
          an older release's    ~/clouddrive/invardia/<installId>, still used when it demonstrably holds THIS install; else it
                                is left as it is, said in one line
        -Resume with no saved install of this tenant and subscription, while another one IS saved: refused.
        -ResourceGroup (only one the person named): refused when the saved install uses another one (Get-SIInstallOtherGroupText).
        Returns @{ Ok; Directory; Message }. Writes nothing.
    #>
    param([Parameter(Mandatory)][string]$InstallId, [string]$StatePath, [string]$TenantId, [string]$SubscriptionId, [string]$ResourceGroup, [switch]$Resume)
    $use = {
        param($d)
        $why = Get-SIInstallOtherGroupText -Directory $d -ResourceGroup $ResourceGroup -Resume:$Resume
        if ($why) { @{ Ok = $false; Directory = ''; Message = $why } } else { @{ Ok = $true; Directory = $d; Message = '' } }
    }
    $foreign = 'The folder {0} holds the install of another tenant or subscription: it is not used and nothing in it is changed. {1}'
    if ("$StatePath".Trim()) {
        if ((Test-SIInstallFolderOwner -Owner (Get-SIInstallFolderOwner -Directory $StatePath) -TenantId $TenantId -SubscriptionId $SubscriptionId) -eq 'other') {
            return @{ Ok = $false; Directory = ''; Message = ($foreign -f $StatePath, 'Give another -StatePath, or leave it out: every tenant and subscription then has a folder of its own.') }
        }
        return (& $use $StatePath)
    }
    $own = Get-SIInstallStateDirectory -InstallId $InstallId -TenantId $TenantId -SubscriptionId $SubscriptionId
    $ow = Get-SIInstallFolderOwner -Directory $own
    if ($ow.Exists) {
        if ((Test-SIInstallFolderOwner -Owner $ow -TenantId $TenantId -SubscriptionId $SubscriptionId) -eq 'other') {
            return @{ Ok = $false; Directory = ''; Message = ($foreign -f $own, 'Give a folder for this install with -StatePath.') }
        }
        return (& $use $own)
    }
    $old = Get-SIInstallStateDirectory -InstallId $InstallId
    $oldOwner = Get-SIInstallFolderOwner -Directory $old
    $is = if ($oldOwner.Exists) { Test-SIInstallFolderOwner -Owner $oldOwner -TenantId $TenantId -SubscriptionId $SubscriptionId } else { '' }
    if ($is -eq 'same') { return (& $use $old) }
    if ($Resume -and ($is -eq 'other' -or @(Get-SIInstallStoredInstalls -InstallId $InstallId | Where-Object { $_.TenantId -ne "$TenantId".Trim() -or $_.SubscriptionId -ne "$SubscriptionId".Trim() }).Count)) {
        return @{ Ok = $false; Directory = ''; Message = ('-Resume continues a saved install, and what is saved here is for another tenant or subscription than tenant {0}, subscription {1}. It is left as it is and nothing was changed. Run the same command without -Resume to start this install, or name the saved one with -TenantId and -SubscriptionId.' -f "$TenantId".Trim(), "$SubscriptionId".Trim()) }
    }
    @{ Ok = $true; Directory = $own; Message = $(if ($is) { 'The folder {0} {1}: it is left as it is, and this install uses {2}.' -f $old, $(if ($is -eq 'other') { 'holds the install of another tenant or subscription' } else { 'does not say which tenant and subscription it is for' }), $own } else { '' }) }
}

function Get-SIInstallParameterMap {
    <#
        PURE apart from reading the parameter file. The install's answers as PARAMETERS (owner 2026-11-02: "i only support one
        method where i get cmdlets with all parameters"): every key of setup\install-parameters.json is a parameter of
        Install-SecurityInsight, named as the key in PascalCase (tenantId -> TenantId). The secret keys (type 'secret':
        installKey) are left out -- a secret never belongs on a command line. Returns [ordered] ParameterName -> @{ Key; Type }.
    #>
    param([string]$SpecPath)
    if (-not $SpecPath) { $SpecPath = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'install-parameters.json') }
    $spec = [IO.File]::ReadAllText($SpecPath) | ConvertFrom-Json
    $map = [ordered]@{}
    foreach ($p in @($spec.parameters)) {
        $key = [string]$p.key; $type = [string]$p.type
        if (-not $key -or $type -eq 'secret') { continue }
        $map[($key.Substring(0, 1).ToUpperInvariant() + $key.Substring(1))] = @{ Key = $key; Type = $type }
    }
    $map
}

function Resolve-SIInstallDirectConfig {
    <#
        The install's answers as PARAMETERS (owner 2026-11-02: every setting is a parameter, no answer file). Every key of
        install-parameters.json has one (Get-SIInstallParameterMap); what is not given keeps its default, as in a config.json
        that leaves it out.
        The answers are written as config.json in the install's state folder, so the same install continues with -Resume
        alone; a check-only run (-PreflightOnly) writes it to a temporary file, never to the state folder.
        Base the parameters are laid over: -ConfigPath (back-compat; a given parameter WINS over it), else on -Resume the state
        folder's config.json from the first run (so a resume can change one answer), else nothing.
        No parameter given: -ConfigPath as it is, or with -Resume the state folder's config.json.
        The one secret a -ConfigPath file may carry (installKey, from Invardia's bundle) is NEVER written into the state
        folder's copy: it is returned as InstallKey, for Invoke-SIGuidedInstall -InstallKey (in memory only).
        The state folder is the install's own, per tenant and subscription (Resolve-SIInstallStateFolder). -Resume without
        -TenantId / -SubscriptionId continues the ONE saved install; with more than one it asks which, never guesses.
        -Bound: the script's $PSBoundParameters. @{ Ok; ConfigPath; Message; InstallKey; StateDirectory } (StateDirectory: the
        folder decided here, for the run; '' = not decided, -ConfigPath as it is).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Bound, [Parameter(Mandatory)][string]$InstallId, [string]$StatePath,
          [switch]$PreflightOnly, [switch]$Resume, [string]$ConfigPath, [string]$SpecPath)
    $map = Get-SIInstallParameterMap -SpecPath $SpecPath
    $boundKeys = @($Bound.Keys)   # $PSBoundParameters has no public Contains(); its Keys work for it and a hashtable alike
    $given = @($map.Keys | Where-Object { $boundKeys -contains $_ })
    $fail = { param($m) @{ Ok = $false; ConfigPath = $null; Message = $m; InstallKey = ''; StateDirectory = '' } }
    $hasFile = [bool]"$ConfigPath".Trim()
    $stored = ''; $storedDir = ''
    if ($Resume -and -not $hasFile) {
        # the saved install -Resume continues: the one of the tenant and subscription given, else the only one there is
        $rt = if ($boundKeys -contains 'TenantId') { "$($Bound['TenantId'])".Trim() } else { '' }
        $rs = if ($boundKeys -contains 'SubscriptionId') { "$($Bound['SubscriptionId'])".Trim() } else { '' }
        if (-not $rt -or -not $rs) {
            if ("$StatePath".Trim()) { $w = Get-SIInstallFolderOwner -Directory $StatePath; if (-not $rt) { $rt = $w.TenantId }; if (-not $rs) { $rs = $w.SubscriptionId } }
            else {
                $saved = @(Get-SIInstallStoredInstalls -InstallId $InstallId | Where-Object { (-not $rt -or $_.TenantId -eq $rt) -and (-not $rs -or $_.SubscriptionId -eq $rs) })
                if ($saved.Count -gt 1) {
                    return (& $fail ('{0} installs are saved here ({1}). Say which one to continue: run the same command with -TenantId ''<tenant id>'' -SubscriptionId ''<subscription id>''. Nothing was changed.' -f $saved.Count, ((@($saved | ForEach-Object { 'tenant {0}, subscription {1}' -f $_.TenantId, $_.SubscriptionId })) -join '; ')))
                }
                if ($saved.Count -eq 1) { $rt = $saved[0].TenantId; $rs = $saved[0].SubscriptionId }
            }
        }
        if ("$StatePath".Trim() -or ($rt -and $rs)) {
            $rf = Resolve-SIInstallStateFolder -InstallId $InstallId -StatePath $StatePath -TenantId $rt -SubscriptionId $rs -Resume
            if (-not $rf.Ok) { return (& $fail $rf.Message) }
            $storedDir = $rf.Directory; $stored = [IO.Path]::Combine($storedDir, 'config.json')
        }
    }
    $hasStored = [bool]($stored -and (Test-Path -LiteralPath $stored))
    if (-not $given.Count) {
        if ($hasFile) { return @{ Ok = $true; ConfigPath = $ConfigPath; Message = ''; InstallKey = ''; StateDirectory = '' } }
        if ($hasStored) { return @{ Ok = $true; ConfigPath = $stored; Message = ('Continuing the install with its answers from {0}' -f $stored); InstallKey = ''; StateDirectory = $storedDir } }
        return (& $fail 'Tell the install where to go: -TenantId ''<tenant id>'' -SubscriptionId ''<subscription id>'' -- every other setting is a parameter too (Get-Help ./Install-SecurityInsight.ps1 -Full).')
    }
    # the base the given parameters are laid over
    $cfg = [ordered]@{}
    $basePath = if ($hasFile) { $ConfigPath } elseif ($hasStored) { $stored } else { '' }
    if ($basePath) {
        if (-not (Test-Path -LiteralPath $basePath)) { return (& $fail ('config.json not found: {0}' -f $basePath)) }
        try { $raw = [IO.File]::ReadAllText($basePath) | ConvertFrom-Json } catch { return (& $fail ('config.json is not valid JSON: {0}' -f $_.Exception.Message)) }
        $h = ConvertTo-SIInstallHashtable $raw
        if ($h -is [System.Collections.IDictionary]) { foreach ($k in @($h.Keys)) { $cfg[[string]$k] = $h[$k] } }
    }
    $installKey = ''
    if ($cfg.Contains('installKey')) { $installKey = [string]$cfg['installKey']; $cfg.Remove('installKey') }
    if ($boundKeys -contains 'InstallId' -or -not "$($cfg['installId'])".Trim()) { $cfg['installId'] = $InstallId }
    foreach ($k in $given) {
        $v = $Bound[$k]; $type = [string]$map[$k].Type
        if ($v -is [System.Management.Automation.SwitchParameter]) { $v = [bool]$v }
        elseif ($v -is [bool]) { }
        elseif ($type -eq 'int') { $v = [int]$v }
        elseif ($type -eq 'upnList') { $v = @(@($v) | ForEach-Object { "$_" -split '[,;\s]+' } | Where-Object { $_ }) }   # "a,b" from a command line too
        else { $v = "$v".Trim() }
        $cfg[[string]$map[$k].Key] = $v
    }
    $missing = @('tenantId', 'subscriptionId' | Where-Object { -not "$($cfg[$_])".Trim() } | ForEach-Object { '-' + $_.Substring(0, 1).ToUpperInvariant() + $_.Substring(1) })
    if ($missing.Count) { return (& $fail ('Also needed: {0}' -f ($missing -join ' '))) }
    if ("$($cfg['collectionScope'])" -eq 'managementGroup' -and -not "$($cfg['managementGroupId'])".Trim()) {
        return (& $fail 'Also needed with -CollectionScope managementGroup: -ManagementGroupId ''<management group id>''')
    }
    $id = [string]$cfg['installId']
    # decided BEFORE anything is written: another tenant's or subscription's folder is never written over
    $folder = Resolve-SIInstallStateFolder -InstallId $id -StatePath $StatePath -TenantId ([string]$cfg['tenantId']) -SubscriptionId ([string]$cfg['subscriptionId']) -ResourceGroup ([string]$cfg['resourceGroup']) -Resume:$Resume
    if (-not $folder.Ok) { return (& $fail $folder.Message) }
    $dir = $folder.Directory
    $json = ConvertTo-Json -InputObject $cfg -Depth 6
    if ($PreflightOnly) {
        $path = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('si-install-{0}-{1}.json' -f $id, [guid]::NewGuid().ToString('N')))
    } else {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
        $path = [IO.Path]::Combine($dir, 'config.json')
    }
    [IO.File]::WriteAllText($path, $json, (New-Object System.Text.UTF8Encoding $false))
    $msg = if ($PreflightOnly) { '' } else { ('Your answers are kept in {0} (run the same install again with -Resume)' -f $path) }
    $msg = (@($folder.Message, $msg) | Where-Object { $_ }) -join [Environment]::NewLine
    @{ Ok = $true; ConfigPath = $path; Message = $msg; InstallKey = $installKey; StateDirectory = $dir }
}

function Read-SIInstallState {
    param([Parameter(Mandatory)][string]$Directory)
    $f = [IO.Path]::Combine($Directory, 'state.json')
    if (-not (Test-Path -LiteralPath $f)) { return $null }
    try { ConvertTo-SIInstallHashtable ([IO.File]::ReadAllText($f) | ConvertFrom-Json) } catch { $null }
}

function Save-SIInstallState {
    <# Written after every step (temp file + move), so a crash never leaves a half-written state. #>
    param([Parameter(Mandatory)]$Ctx)
    if ($Ctx.PreflightOnly) { return }
    $dir = $Ctx.StateDirectory
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $s = $Ctx.State
    $s['updatedAt'] = (& $Ctx.Seams.Now).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $json = ConvertTo-Json -InputObject $s -Depth 10
    $f = [IO.Path]::Combine($dir, 'state.json'); $tmp = $f + '.tmp'
    [IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    if (Test-Path -LiteralPath $f) { Remove-Item -LiteralPath $f -Force }
    Move-Item -LiteralPath $tmp -Destination $f
}

function Send-SIInstallEvent {
    <# Builds the event, prints a line for the person at the shell, and hands it to the reporter. A failing reporter never stops the install. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$StepId, [Parameter(Mandatory)][string]$State,
          $DurationMs, [string]$Message, $Action, $Detail, $Outputs)
    $Ctx.State['seq'] = 1 + [int]$Ctx.State['seq']
    $ev = New-SIInstallEvent -InstallId $Ctx.InstallId -Seq ([int]$Ctx.State['seq']) -StepId $StepId -State $State -At (& $Ctx.Seams.Now) `
        -DurationMs $DurationMs -Message $Message -Action $Action -Detail $Detail -Outputs $Outputs
    $Ctx.Events.Add($ev)
    $color = switch ($State) { 'ok' { 'Green' } 'warning' { 'Yellow' } 'failed' { 'Red' } 'completed' { 'Green' } 'skipped' { 'DarkGray' } default { 'Cyan' } }
    $line = '[{0,-9}] {1}{2}' -f $State, $ev.step.title, $(if ($ev.message) { ' -- ' + $ev.message } else { '' })
    Write-SIInstallConsole -Ctx $Ctx -Text $line -Color $color
    if ($ev.action) {
        if ($ev.action.text) { Write-SIInstallConsole -Ctx $Ctx -Text ('            ' + $ev.action.text) -Color $color }
        if ($ev.action.command) { foreach ($l in ($ev.action.command -split "`r?`n")) { Write-SIInstallConsole -Ctx $Ctx -Text ('              ' + $l) -Color $color } }
    }
    if ($Ctx.Reporter) {
        try { & $Ctx.Reporter $ev } catch { Write-SIInstallConsole -Ctx $Ctx -Text ('(the status could not be sent: {0})' -f $_.Exception.Message) -Color 'DarkYellow' }
    }
    $ev
}

function Send-SIInstallFailureTelemetry {
    <#
        #427 (framework UPLINK-FIX, owner 2026-10-07): a failed install step is reported to Invardia's uplink -- Job
        si-install, FailedStep = the step id, ErrorClass from the text, the version. Identified with the install key when the
        install has one (Pro, the key from the installation bundle; the tenant it installs into), anonymous otherwise (no
        tenant, no host, no text). The telemetry switch is honoured (SI_Telemetry_Enabled / SI_TELEMETRY_ENABLED = false:
        nothing is built or sent). The same reports and status page as before; this is in addition. NEVER throws.
          $Ctx.Seams.Telemetry  { param($Job, $Step, $Text, $Context) } -- the test seam (it gets $null as the context)
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$StepId, [AllowEmptyString()][string]$Message)
    try {
        $seam = $null; if ($Ctx.Seams -and $Ctx.Seams.Contains('Telemetry')) { $seam = $Ctx.Seams['Telemetry'] }
        if ($seam -is [scriptblock]) { return (& $seam 'install' $StepId $Message $null) }
        if ($WhatIfPreference) { return $null }   # -WhatIf (the checks only) sends nothing anywhere -- not even a failure report
        if (-not (Get-Command -Name Send-SITelemetryFailure -ErrorAction SilentlyContinue)) { return $null }
        if (-not (Test-SITelemetryEnabled)) { return $null }
        if (Get-Module -Name Pester) { return $null }   # a test session never builds a context or sends
        $key = [string]$Ctx.InstallKey
        $tid = ''; if ($Ctx.Values -and $Ctx.Values.Contains('tenantId')) { $tid = [string]$Ctx.Values['tenantId'] }
        # the ring the install follows (the wizard's answer, framework §8.4 / §8.7); no answer = the configuration's SI_UpdateRing
        # 3.1.83 (INSTALL-1 point 4): the ring of THIS run (given, else on record, else 3; not known = none said)
        $ringArg = @{}
        if (Get-Command -Name Get-SIInstallUpdateRing -ErrorAction SilentlyContinue) { $rn = Get-SIInstallUpdateRing -Ctx $Ctx; if ($null -ne $rn) { $ringArg.UpdaterRing = $rn } }
        elseif ($Ctx.Values -and $Ctx.Values.Contains('updateRing') -and "$($Ctx.Values['updateRing'])".Trim()) { $ringArg.UpdaterRing = $Ctx.Values['updateRing'] }
        $context = Get-SITelemetryContext -License $null -InstallKey $key -TenantId $tid -Edition $(if ([string]$Ctx.Edition -eq 'pro') { 'pro' } else { 'community' }) @ringArg
        Send-SITelemetryFailure -Job install -Step $StepId -ErrorMessage $Message -Context $context
    } catch { $null }
}

function Send-SIInstallProgress {
    <#
        #564 (Invardia + PIM, customer I 2026-10-10): a long step (the image build and the jobs, 20-35 minutes; the web app; the
        databases) posts its SUB-STEPS as 'started' events of the step that runs, with the sub-step in the message -- so the
        status page and support can tell work from a hang. Also the "waiting: sign-in required for <resource> in tenant <t>"
        line before a browser window opens. The event contract is unchanged (state 'started'). -Ctx: the install's context
        (default: the one that runs, $global:SI_InstallActiveContext). Never throws; nothing without a running step.
    #>
    param($Ctx, [Parameter(Mandatory)][string]$Message)
    try {
        if (-not $Ctx) { $Ctx = Get-Variable -Scope Global -Name SI_InstallActiveContext -ValueOnly -ErrorAction Ignore }
        if (-not ($Ctx -is [System.Collections.IDictionary]) -or -not $Ctx['CurrentStepId']) { return }
        $m = ("$Message" -replace '\s+', ' ').Trim()
        if (-not $m) { return }
        $null = Send-SIInstallEvent -Ctx $Ctx -StepId ([string]$Ctx['CurrentStepId']) -State 'started' -Message $m
    } catch { }
}

function Test-SIInstallSubStepLine {
    <# PURE. Is this output line of a product script a sub-step header ("[2/5] ...", "== 4. Container Apps ...", "STEP ...")? #>
    param([AllowEmptyString()][string]$Line)
    [bool]("$Line" -match '^\s*(\[\d+/\d+\]\s+\S|==\s+\S|STEP\s+\d)')
}

function Invoke-SIInstallStep {
    <# Runs one step: 'started', then ok / warning / skipped, or failed with message + action. Returns the end state. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$StepId, [Parameter(Mandatory)][scriptblock]$Body)
    $t0 = & $Ctx.Seams.Now
    # #564: the step that runs now -- sub-step and sign-in events are posted under it (Send-SIInstallProgress)
    $Ctx['CurrentStepId'] = $StepId
    $null = Send-SIInstallEvent -Ctx $Ctx -StepId $StepId -State 'started'
    try {
        # #876: a hand-over sign-in that is about to run out stops the step BEFORE it starts -- never half a step
        # (a context without facts -- a test's, or one built before the facts are read -- is not a hand-over sign-in)
        if ($StepId -ne 'preflight-signin' -and $null -ne $Ctx.Facts -and [string]$Ctx.Facts['signInMethod'] -eq 'Handoff') {
            $hc = Get-SIInstallHandoffCheck -Ctx $Ctx
            if ($hc.Expired.Count) { throw (New-SIInstallFailure -Message (Get-SIHandoffExpiredText -Resource '') -ActionText 'Get a fresh code on the installation page, then run:' -Command $Ctx.ResumeCommand) }
        }
        # The step's RESULT is its last result object; anything else a step lets slip into the pipeline is ignored.
        $r = @(& $Body $Ctx) | Where-Object { $null -ne $_ -and $_.PSObject.Properties['State'] -and $_.PSObject.Properties['Message'] } | Select-Object -Last 1
        if ($null -eq $r) { $r = New-SIInstallResult -State 'ok' }
        $ms = [long]((& $Ctx.Seams.Now) - $t0).TotalMilliseconds
        # The status page's contract (Invardia): an action ALWAYS has both text and a command. A note without a command
        # is part of the message instead.
        $act = $r.Action; $msgOut = [string]$r.Message
        if ($act -and -not ([string](Get-SIInstallProp $act 'command')).Trim()) {
            $note = ([string](Get-SIInstallProp $act 'text')).Trim()
            if ($note) { $msgOut = Join-SIInstallMessageNote -Message $msgOut -Note $note }
            $act = $null
        } elseif ($act -and -not ([string](Get-SIInstallProp $act 'text')).Trim()) {
            $act = [ordered]@{ text = 'For someone with the rights to run:'; command = [string](Get-SIInstallProp $act 'command') }
        }
        $null = Send-SIInstallEvent -Ctx $Ctx -StepId $StepId -State $r.State -DurationMs $ms -Message $msgOut -Action $act -Detail $r.Detail
        if ($StepId -like 'preflight-*') { }
        elseif ($r.State -eq 'warning') {
            $Ctx.State['pending'][$StepId] = [ordered]@{ message = (Protect-SIInstallText ([string]$r.Message)); command = $(if ($r.Action) { Protect-SIInstallText ([string](Get-SIInstallProp $r.Action 'command')) } else { $null }) }
        } elseif ($Ctx.State['pending'].Contains($StepId)) { $Ctx.State['pending'].Remove($StepId) }
        return $r.State
    } catch {
        $ex = $_.Exception
        $errRecord = $_
        $ms = [long]((& $Ctx.Seams.Now) - $t0).TotalMilliseconds
        $action = $ex.Data['SIInstallAction']
        if (-not $action) { $action = [ordered]@{ text = 'Fix the cause above, then run the install command again: it continues from this step.'; command = $Ctx.ResumeCommand } }
        # A failure always tells the person what to run: with no command of its own, it is the resume command.
        if (-not ([string](Get-SIInstallProp $action 'command')).Trim()) {
            $txt = ([string](Get-SIInstallProp $action 'text')).Trim()
            if (-not $txt) { $txt = 'Fix the cause above, then run the install command again: it continues from this step.' }
            $action = [ordered]@{ text = $txt; command = $Ctx.ResumeCommand }
        } elseif (-not ([string](Get-SIInstallProp $action 'text')).Trim()) {
            $action = [ordered]@{ text = 'Run this, then run the install command again: it continues from this step.'; command = [string](Get-SIInstallProp $action 'command') }
        }
        $detail = $ex.Data['SIInstallDetail']
        # the WHOLE error, not only its summary line: Azure's error body, a policy denial's names, where it happened
        $full = @(Get-SIInstallErrorText -Record $errRecord -Context $StepId)
        if ($full.Count) {
            if ($null -eq $detail) { $detail = [ordered]@{} }
            if ($detail -is [System.Collections.IDictionary]) { $detail['error'] = $full }
        }
        $failMsg = $ex.Message
        # framework 12.11d item 3: a create Azure refused because a globally unique name is taken (a raw 409 Conflict) is said
        # in plain words with the way out, whatever the step wrapped it in ("... failed: <Azure's 409 text>"); never over the
        # name check's own plain message
        if ($failMsg -notmatch '^(Names:|Azure did not create)') {
            $nc = $null
            try { $nc = Get-SIInstallNameConflictFailure -Ctx $Ctx -Text ((@($ex.Message) + @($full)) -join "`n") } catch { $nc = $null }
            if ($nc) { $failMsg = $nc.Message; $action = [ordered]@{ text = $nc.ActionText; command = $Ctx.ResumeCommand } }
        }
        # #876: a handed-over token ran out INSIDE the step (whatever the step made of the error): said in one plain line
        $hoExp = [string](Get-Variable -Scope Global -Name SI_SetupHandoffExpired -ValueOnly -ErrorAction Ignore)
        if ($hoExp) {
            $global:SI_SetupHandoffExpired = $null
            $failMsg = Get-SIHandoffExpiredText -Resource $hoExp
            $action = [ordered]@{ text = 'Get a fresh code on the installation page, then run:'; command = $Ctx.ResumeCommand }
        }
        $null = Send-SIInstallEvent -Ctx $Ctx -StepId $StepId -State 'failed' -DurationMs $ms -Message $failMsg -Action $action -Detail $detail
        Write-SIInstallErrorDetail -Ctx $Ctx -Record $errRecord -Context $StepId
        # #427: the failed step reaches Invardia's uplink too (step id, error class + text, version) -- never stops the install
        $null = Send-SIInstallFailureTelemetry -Ctx $Ctx -StepId $StepId -Message $ex.Message
        return 'failed'
    }
}

# ---------------------------------------------------------------------------------------------------------------
# Lazily-run product scripts shared by several steps
# ---------------------------------------------------------------------------------------------------------------
function Test-SIInstallRegionRefused {
    <# PURE. Azure's answer says the REGION does not take new resources of this kind for this subscription (the first
       rehearsal of a customer-run install, 2026-10-12: a Log Analytics workspace in westeurope) -- not a missing right,
       not a policy of the customer's own. #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    [bool]("$Text" -match '(?i)RequestDisallowedByAzure|locationineligible|not accepting new customers|LocationNotAvailableForResourceType|RegionDoesNotAllowProvisioning|is not available in (the )?(location|region)')
}

function Get-SIInstallInfra {
    <#
        Initialize-SIInfra -- ONE proven script creates the workspace, the data collection endpoint, the storage account
        and the Key Vault (idempotent). The first of those four steps that runs calls it; the others report from its
        result. A resumed install calls it again (it re-uses what exists).
    #>
    param([Parameter(Mandatory)]$Ctx)
    if ($Ctx.Cache.Contains('infra')) { return $Ctx.Cache['infra'] }
    $v = $Ctx.Values; $n = $Ctx.Names
    $r = Invoke-SIInstallScript -Ctx $Ctx -RelativePath 'setup/ConfigWizard/backend/Initialize-SIInfra.ps1' -Arguments ([ordered]@{
        # NO -SpnObjectId: the ENGINE's runtime roles (storage data, Key Vault Secrets / Certificate User, Log Analytics /
        # Monitoring Contributor, Metrics Publisher) are never the caller's -- not a person, never the Invardia Support app
        # (found 2026-11-27: the Support app ran setup at three installs and got them as "the SPN"). The engine runs as its
        # managed identity, which the container setup grants from si-identity-rights.json (framework RIGHTS-1); the
        # installer's own vault access is the temporary Secrets / Crypto Officer of the key-vault step, removed at the end.
        TenantId = [string]$v['tenantId']; SubscriptionId = [string]$v['subscriptionId']
        SupportAppId = [string]$v['supportAppId']
        ResourceGroupName = $n.ResourceGroup; Location = [string]$v['location']; WorkspaceName = $n.Workspace; DceName = $n.Dce
        StorageAccountName = $n.StorageAccount; CreateKeyVault = $true; KeyVaultName = $n.KeyVault
        Ring = 'prod'; Edition = $Ctx.Edition; Hosting = 'ca'; Owner = [string]$v['owner']
        # #866: a private install creates its storage and Key Vault with no public access (their endpoints follow at once)
        PrivateNetwork = [bool]$v['privateNetwork'] })
    if ($r.Error) {
        # Azure does not take new resources of this kind in the chosen region for this subscription: said in plain words,
        # with what to change -- the raw answer alone ("RequestDisallowedByAzure") tells an installer nothing
        if (Test-SIInstallRegionRefused -Text ([string]$r.Error)) {
            $act = Get-SIInstallChangeAnswer -Ctx $Ctx -PageField 'Azure region' -Set ([ordered]@{ Location = '' }) `
                -Lead ('Choose another region for this install; the resource group {0} can stay where it is.' -f $n.ResourceGroup)
            throw (New-SIInstallFailure -Message ('Azure does not accept new resources of this kind in the region {0} for this subscription (its answer: the region is not accepting new customers). Nothing is wrong with your rights.' -f [string]$v['location']) `
                @act -Detail @{ log = (Get-SIInstallTail $r.Text) })
        }
        throw (New-SIInstallFailure -Message ('Creating the workspace, data collection endpoint, storage and Key Vault failed: {0}' -f $r.Error) `
            -ActionText 'Fix the cause, then run the install command again: it continues from this step.' -Command $Ctx.ResumeCommand -Detail @{ log = (Get-SIInstallTail $r.Text) })
    }
    $infra = @($r.Objects | Where-Object { Get-SIInstallProp $_ 'WorkspaceResourceId' }) | Select-Object -Last 1
    if (-not $infra) { throw (New-SIInstallFailure -Message 'The infrastructure step returned no result.' -Detail @{ log = (Get-SIInstallTail $r.Text) }) }
    $keep = [ordered]@{}
    foreach ($k in 'SubscriptionId', 'Location', 'ResourceGroupName', 'DcrResourceGroupName', 'StorageResourceGroupName', 'WorkspaceName', 'WorkspaceResourceId',
                   'DceName', 'DceIngestionUri', 'StorageAccountName', 'StorageAccountResourceId', 'KeyVaultName', 'KeyVaultUri') { $keep[$k] = Get-SIInstallProp $infra $k }
    $Ctx.Facts['infra'] = $keep
    $Ctx.Cache['infra'] = $keep
    $keep
}

function Invoke-SIInstallVaultShape {
    <#
        FRAMEWORK INSTALLER RULE 11 on a resume past the Key Vault step: the install's vault set to its network shape and
        READ BACK (Set-SIKeyVaultRule11 -- private: public access Disabled, firewall Deny, bypass AzureServices, no IP or
        network rules; public: bypass AzureServices) before a later step writes a key or secret to it. Returns
        @{ Ok; Message }; never throws.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $v = $Ctx.Values; $n = $Ctx.Names
    $r = Invoke-SIInstallArmTry -Ctx $Ctx -Command 'Set-SIKeyVaultRule11' -Arguments ([ordered]@{ VaultName = $n.KeyVault; ResourceGroupName = $n.ResourceGroup; Private = [bool]$v['privateNetwork'] })
    if (-not $r.Ok) { return @{ Ok = $false; Message = ('Key Vault {0}: its network could not be set and read back before the next steps write to it: {1}' -f $n.KeyVault, $r.Error) } }
    $shape = [string](Get-SIInstallProp $r.Value 'Shape')
    @{ Ok = $true; Message = $(if ($shape) { 'Key Vault {0}: network {1} and read back ({2}).' -f $n.KeyVault, $(if ([bool](Get-SIInstallProp $r.Value 'Changed')) { 'set' } else { 'already right' }), $shape } else { '' }) }
}

function Invoke-SIInstallBootstrap {
    <#
        Bootstrap-ContainerAppJob -UseManagedIdentity -GrantIdentityRoles -- ONE proven script makes the registry, builds
        the image, makes the Container Apps environment, the identity and its grants, and the jobs. The image step runs it
        whole; later steps check their part and run it again (without the image build) only when their part is missing.
    #>
    param([Parameter(Mandatory)]$Ctx, [switch]$SkipImageBuild)
    $v = $Ctx.Values; $n = $Ctx.Names
    $a = [ordered]@{
        Engines = @($Ctx.Engines); ResourceGroupName = $n.ResourceGroup; Location = [string]$v['location']; AcrName = $n.Acr; EnvName = $n.ContainerEnv
        ImageTag = $Ctx.ImageTag; UseManagedIdentity = $true; ManagedIdentityName = $n.ManagedIdentity; GrantIdentityRoles = $true
        # the install's OWN answers, explicitly: never a subscription from a global left in the session (live 2026-10-06 on the
        # development machine: ring 1's subscription was used). DATA-SI3-B004: Bootstrap reads NO settings file -- the database
        # pointer is the names this install is about to create (the database need not exist yet: Bootstrap never opens it),
        # and the install's settings are the table the guided install keeps (Get-SIInstallSettingTable)
        SubscriptionId = [string]$v['subscriptionId']
        SqlServer = (Get-SIInstallSqlFqdn -Ctx $Ctx); SqlDatabase = $script:SIInstallProDatabase; KeyVaultName = $n.KeyVault
        Settings = [hashtable](ConvertTo-SIInstallPlainTable (Get-SIInstallSettingTable -Ctx $Ctx))
        IdentityReaderScopes = @(Get-SIInstallReaderScopes -Values $v)
        # #830: no RiskAnalysisSendToLogAnalytics -- the copy of the report rows to Log Analytics is an optional output, off by
        # default (the jobs follow the setting; a job env value would hold it on)
        # #250: the default templates are installed by the install's own 'pro-templates' step, as the person installing
        SkipTemplateInstall = $true
    }
    if ([bool]$v['aiClassification']) { $a.RiskAnalysisBuildSummaryByAI = $true }
    # #715: Bootstrap drops a ServiceNow job no setting asks for -- the ServiceNow jobs of the list are asked for here
    if (Get-Command Get-SIInstallServiceNowSwitches -ErrorAction SilentlyContinue) {
        $snow = Get-SIInstallServiceNowSwitches -Engines @($Ctx.Engines)
        foreach ($k in $snow.Keys) { $a[$k] = $snow[$k] }
    }
    # #236: asset tagging's own identity gets its WRITE grants only when the install asks for them (off by default).
    if (@($Ctx.Engines) -contains 'asset-tagging' -and [bool]$v['assetTaggingWrites']) { $a.GrantTaggingRoles = $true }
    # CR5 step 2 (#655) / #1755: asset tagging's identity by the install's names table -- ALWAYS passed (Bootstrap has no
    # old-name default any more: it resolves by role), so an install on either set of names runs with exactly its own
    $tagName = Get-SISetupComponentName -Names $n -Key TaggingIdentity
    if ("$tagName".Trim()) { $a.TaggingIdentityName = $tagName }
    if ($SkipImageBuild) { $a.SkipImageBuild = $true }
    # #681: private networking -- the environment is created in the customer's subnet, internal (the subnet step made it)
    if ([bool]$v['privateNetwork'] -and [string]$Ctx.Facts['appsSubnetId']) { $a.InfrastructureSubnetId = [string]$Ctx.Facts['appsSubnetId']; $a.EnvironmentInternal = $true }
    # framework installer rule 11b: a private install's registry was made private by the private-network-registry step;
    # Bootstrap never creates or uses a public one, and every image build runs on the registry's agent pool in the network
    if ([bool]$v['privateNetwork']) {
        $a.PrivateRegistry = $true
        $a.AcrAgentPool = $(if ([string]$Ctx.Facts['acrAgentPool']) { [string]$Ctx.Facts['acrAgentPool'] } else { (Get-SIPrivateNetworkNames).AgentPool })
    }
    $sched = Get-SIInstallSchedules -RunHourUtc ([int]$v['runHourUtc'])
    foreach ($k in $sched.Keys) { $a[$k] = $sched[$k] }
    $a.SchedulesForNewJobs = $true   # a job that is there keeps the time it has
    $r = Invoke-SIInstallScript -Ctx $Ctx -RelativePath 'Bootstrap-ContainerAppJob.ps1' -Arguments $a
    $Ctx.Cache['bootstrapRan'] = $true
    # rule 11 (found resources end private): an EMPTY environment that was not internal in the subnet was replaced -- recorded
    $rep = @((@($r.Text) -join "`n") -split "`r?`n" | Where-Object { $_ -match 'ENVIRONMENT REPLACED:' }) | Select-Object -Last 1
    if ($rep) { $Ctx.Facts['environmentReplaced'] = ([string]$rep).Trim() }
    if ($r.Error) {
        # Azure's own error code: no free Container Apps capacity in the region. The message says so (SI-SetupArm.ps1): nothing to fix
        if ([string]$r.Error -match '\bManagedEnvironmentCapacityHeavyUsageError\b') {
            # the finished steps stay where they are; the next run removes the failed (empty) environment and makes it again in
            # -Location. A private install's environment has to be in the region of its virtual network: no other region there
            $later = 'Run the same command with -Resume later: it continues from this step.'
            $act = if ([bool]$v['privateNetwork']) { @{ ActionText = $later; Command = $Ctx.ResumeCommand } }
                   else { Get-SIInstallChangeAnswer -Ctx $Ctx -PageField 'Azure region' -Set ([ordered]@{ Location = '' }) -Lead ($later + ' Or continue in another region now.') }
            throw (New-SIInstallFailure -Message ('The container setup failed: {0}' -f $r.Error) @act -Detail @{ log = (Get-SIInstallTail $r.Text) })
        }
        if (Test-SIInstallRegionRefused -Text ([string]$r.Error)) {
            $act = Get-SIInstallChangeAnswer -Ctx $Ctx -PageField 'Azure region' -Set ([ordered]@{ Location = '' }) -Lead 'Choose another region for this install.'
            throw (New-SIInstallFailure -Message ('Azure does not accept new resources of this kind in the region {0} for this subscription: {1}' -f [string]$v['location'], $r.Error) `
                @act -Detail @{ log = (Get-SIInstallTail $r.Text) })
        }
        throw (New-SIInstallFailure -Message ('The container setup failed: {0}' -f $r.Error) `
            -ActionText 'Fix the cause, then run the install command again: it continues from this step.' -Command $Ctx.ResumeCommand -Detail @{ log = (Get-SIInstallTail $r.Text) })
    }
    $r
}

function Get-SIInstallGrantReport {
    <# Grant-SIIdentity -AllowSchemaCreate -Apply, run once for the three grant steps (idempotent; a resumed install runs it again). #>
    param([Parameter(Mandatory)]$Ctx)
    if ($Ctx.Cache.Contains('grants')) { return $Ctx.Cache['grants'] }
    $v = $Ctx.Values; $n = $Ctx.Names
    $tblG = Get-SIInstallSettingTable -Ctx $Ctx
    $r = Invoke-SIInstallScript -Ctx $Ctx -RelativePath 'setup/Grant-SIIdentity.ps1' -Arguments ([ordered]@{
        IdentityName = $n.ManagedIdentity; IdentityResourceGroup = $n.ResourceGroup; SubscriptionId = [string]$v['subscriptionId']
        # DATA-SI3-B004: the install's values as parameters (Grant-SIIdentity reads no settings file)
        WorkspaceResourceId = [string]$tblG['SI_WorkspaceResourceId']; StorageAccountName = [string]$tblG['SI_StorageAccount']
        StorageResourceGroup = [string]$tblG['SI_StorageResourceGroup']; DcrResourceGroup = [string]$tblG['SI_DcrResourceGroup']
        ReaderScopes = @(Get-SIInstallReaderScopes -Values $v); KeyVaultName = $n.KeyVault; AllowSchemaCreate = $true; Apply = $true })
    if ($r.Error) {
        throw (New-SIInstallFailure -Message ('Granting SecurityInsight''s identity its access failed: {0}' -f $r.Error) -Detail @{ log = (Get-SIInstallTail $r.Text) })
    }
    $rep = Read-SIInstallGrantReport -Lines $r.Text -SubscriptionId ([string]$v['subscriptionId']) -ResourceGroup $n.ResourceGroup
    $rep | Add-Member -NotePropertyName Log -NotePropertyValue (Get-SIInstallTail $r.Text) -Force
    $Ctx.Cache['grants'] = $rep
    $rep
}

function Get-SIInstallGrantCommand {
    <# The exact command that re-runs SecurityInsight's own grants -- for an admin, in a shell holding this install's files. #>
    param([Parameter(Mandatory)]$Ctx)
    $n = $Ctx.Names
    "./setup/Grant-SIIdentity.ps1 -IdentityName {0} -IdentityResourceGroup {1} -KeyVaultName {2} -ReaderScopes {3} -AllowSchemaCreate -Apply" -f $n.ManagedIdentity, $n.ResourceGroup, $n.KeyVault, ((Get-SIInstallReaderScopes -Values $Ctx.Values) -join ',')
}

function Get-SIInstallPipelineTimeZone {
    <#
        #306: the time zone the daily pipeline's start time is read in. The wizard's answer; else this machine's time zone
        (-Local, default [TimeZoneInfo]::Local -- a Windows id on Windows, an IANA id on Linux; both are accepted); else,
        when the machine runs on UTC (Azure Cloud Shell does), -Fallback: the time zone of the install's Azure region (Danish
        time, Europe/Copenhagen, when the region is not known).
    #>
    param([AllowEmptyString()][string]$Answer, [TimeZoneInfo]$Local = [TimeZoneInfo]::Local, [string]$Fallback = 'Europe/Copenhagen')
    if ($Answer.Trim()) { return $Answer.Trim() }
    $id = if ($Local) { [string]$Local.Id } else { '' }
    if (-not $id -or $id -in @('UTC', 'Etc/UTC', 'Coordinated Universal Time', 'Etc/GMT', 'GMT') -or ($Local -and $Local.BaseUtcOffset -eq [TimeSpan]::Zero -and -not $Local.SupportsDaylightSavingTime)) { return $(if ("$Fallback".Trim()) { "$Fallback".Trim() } else { 'Europe/Copenhagen' }) }
    # The jobs run on Linux: a Windows id (Romance Standard Time, from an install run on Windows) is written as its IANA
    # id where this PowerShell can convert it (.NET 6+) -- portable, and what the setting documents (live 2026-10-06).
    $conv = [TimeZoneInfo].GetMethod('TryConvertWindowsIdToIanaId', [Type[]]@([string], [string].MakeByRefType()))
    if ($conv -and $id -notmatch '/') {
        $iana = $null
        try { if ([TimeZoneInfo]::TryConvertWindowsIdToIanaId($id, [ref]$iana) -and $iana) { return [string]$iana } } catch { }
    }
    $id
}

function Get-SIInstallPipelineSchedule {
    <#
        PURE (over the machine's zone for a chosen time). The daily pipeline a new install writes (owner 2026-10-21: the update at 18:30, the pipeline at 19:00, done the next morning; before that 2026-10-15: the update
        at 23:00, the pipeline at 23:30, complete by 08:00 -- "11pm local time for region"): no start time answered, or the
        shipped default 19:00 = 19:00 in the time zone of -Region, the Azure region the install goes into
        (Get-SINightlyNewInstallSchedule; a region not known = Danish time, Europe/Copenhagen, and Line says so), whatever
        zone was answered; a start time of the customer's own = that time in the zone they gave (Get-SIInstallPipelineTimeZone).
        Returns @{ StartTime; TimeZone; Region; Known; Line }.
    #>
    param([AllowEmptyString()][string]$StartAnswer, [AllowEmptyString()][string]$ZoneAnswer, [TimeZoneInfo]$Local = [TimeZoneInfo]::Local,
          [AllowEmptyString()][string]$Region = '')
    $nz = Get-SINightlyNewInstallSchedule -Region $Region
    $t = "$StartAnswer".Trim()
    if (-not $t -or $t -eq $nz.PipelineStart) { return [pscustomobject]@{ StartTime = $nz.PipelineStart; TimeZone = $nz.PipelineZone; Region = $nz.Region; Known = $nz.Known; Line = $nz.Line } }
    [pscustomobject]@{ StartTime = $t; TimeZone = (Get-SIInstallPipelineTimeZone -Answer $ZoneAnswer -Local $Local -Fallback $nz.PipelineZone); Region = $nz.Region; Known = $nz.Known; Line = '' }
}

function Save-SIInstallBundleKey {
    <#
        #240 / #417: the Invardia install key from the bundle (config.json installKey) -> the install's Key Vault
        (SI-Invardia-InstallKey), retried while a new role assignment settles. Never echoed. Returns $true when stored
        (and sets the fact installKeyStored); $false otherwise -- a bundle key is NEVER replaced by a claim.
    #>
    param([Parameter(Mandatory)]$Ctx, [int]$Tries = 18)
    if (-not $Ctx.InstallKey) { return $false }
    $ok = $false; $last = ''
    $sec = ConvertTo-SecureString -String ([string]$Ctx.InstallKey) -AsPlainText -Force
    # ONLY the vault's refusal of a right granted a minute ago is waited for (20 s steps, about 6 minutes); any other
    # failure -- a vault that is not there, a bad name -- stops at once with its own reason
    foreach ($try in 1..$Tries) {
        try { $null = Invoke-SIInstallAz -Ctx $Ctx -Command 'Set-SIAzKeyVaultSecret' -Arguments ([ordered]@{ VaultName = $Ctx.Names.KeyVault; Name = 'SI-Invardia-InstallKey'; SecretValue = $sec; ErrorAction = 'Stop' }); $ok = $true; break }
        catch {
            $last = $_.Exception.Message
            if (-not (Test-SIAccessNotYetAnswer -Text $last)) { break }
            if ($try -lt $Tries) { & $Ctx.Seams.Sleep 20 }
        }
    }
    $sec = $null
    if ($ok) { $Ctx.Facts['installKeyStored'] = $true; $Ctx.Facts['installKeySha256'] = Get-SIInstallKeyHash ([string]$Ctx.InstallKey) }
    else { $Ctx.Facts['lastSecretError'] = (Protect-SIInstallText $last) }
    $ok
}

function Get-SIInstallKeyHash {
    <# PURE. #479: the SHA-256 (hex) of an install key -- kept in the state to tell a NEW key from the stored one, never the key. #>
    param([AllowEmptyString()][string]$Key)
    if (-not $Key) { return '' }
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Key)) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
}

function Get-SIInstallKeyRotation {
    <#
        #479: every enrollment claim issues a NEW install key and stops the previous one -- the install keeps only the
        LAST. On a resume whose config.json carries a different key than the one an earlier run stored (its hash in the
        state), the key is stored again: returns the completed steps to run again (key-vault) and clears installKeyStored.
        A key from before the hash was recorded counts as different (storing the same value again is harmless).
        Clears installKeyStored in -Facts when the key is new. Returns @{ Rotated; Completed }.
    #>
    param([AllowEmptyString()][string]$InstallKey, [AllowNull()][System.Collections.IDictionary]$Facts, [AllowEmptyCollection()][string[]]$Completed = @())
    $none = [pscustomobject]@{ Rotated = $false; Completed = @($Completed) }
    if (-not $InstallKey -or $null -eq $Facts -or -not [bool]$Facts['installKeyStored']) { return $none }
    if ([string]$Facts['installKeySha256'] -eq (Get-SIInstallKeyHash $InstallKey)) { return $none }
    $Facts['installKeyStored'] = $false
    [pscustomobject]@{ Rotated = $true; Completed = @($Completed | Where-Object { $_ -ne 'key-vault' }) }
}

function Get-SIInstallMailbox {
    <# PURE. The shared mailbox: the answer mailFrom, else SecurityInsight@<the installer's sign-in domain>; '' when unknown. #>
    param([Parameter(Mandatory)]$Ctx)
    $a = "$($Ctx.Values['mailFrom'])".Trim()
    if ($a) { return $a }
    $upn = "$($Ctx.Facts['userPrincipalName'])".Trim()
    if ($upn -match '@([^@\s]+\.[^@\s]+)$') { return ('SecurityInsight@{0}' -f $Matches[1]) }
    ''
}

function Get-SIInstallMailRecipients {
    <#
        PURE. The report recipients: ONLY the addresses given for that purpose (the answer mailTo). Never the person
        installing (owner 2026-11-10: the installer's own address ended up on a customer's report lists): with no answer
        the lists stay empty, and the customer chooses the people in Get Started (Who gets the reports), where the
        signed-in person's address is at most suggested.
    #>
    param([Parameter(Mandatory)]$Ctx)
    @(@($Ctx.Values['mailTo']) | Where-Object { "$_".Trim() } | ForEach-Object { "$_".Trim() })
}

function Get-SIInstallBaseSettings {
    <#
        DATA-SI3-B004. PURE apart from Get-SIInstallInfra (cached). The settings a new install starts with -- what the retired
        settings file's body once carried for a guided install (managed identity, no SPN, no secret): the infrastructure the
        install made (workspace, data collection endpoint and rule group, storage), the output sinks, the shipped engine and
        Risk Analysis defaults, Azure OpenAI's endpoint and deployment (the key is a Key Vault reference, never here) and SMTP's
        server (its password is a Key Vault reference). A table, never a file.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $v = $Ctx.Values
    # the infrastructure the install recorded (a resume reads it from the saved state), else made / read now
    $infra = if ($Ctx.Cache.Contains('infra')) { $Ctx.Cache['infra'] } elseif ($Ctx.Facts -and $Ctx.Facts['infra']) { $Ctx.Facts['infra'] } else { Get-SIInstallInfra -Ctx $Ctx }
    $iv = { param($n) if ($null -eq $infra) { '' } elseif ($infra -is [System.Collections.IDictionary]) { [string]$infra[$n] } elseif ($infra.PSObject.Properties[$n]) { [string]$infra.$n } else { '' } }
    $t = [ordered]@{
        SI_ManagedIdentityClientId = [string]$Ctx.Facts['identityClientId']
        SI_Location = (& $iv 'Location'); SI_AzSubscriptionId = (& $iv 'SubscriptionId')
        SI_WorkspaceName = (& $iv 'WorkspaceName'); SI_WorkspaceResourceGroup = (& $iv 'ResourceGroupName'); SI_WorkspaceResourceId = (& $iv 'WorkspaceResourceId')
        SI_DceName = (& $iv 'DceName'); SI_DceIngestionUri = (& $iv 'DceIngestionUri'); SI_DceResourceGroup = (& $iv 'ResourceGroupName'); SI_DcrResourceGroup = (& $iv 'DcrResourceGroupName')
        SI_TableNamePattern = 'SI_{0}_Profile'
        SI_RiskAnalysis_DcrName_Detailed = 'dcr-si-risk-analysis-detailed'; SI_RiskAnalysis_DcrName_Summary = 'dcr-si-risk-analysis-summary'
        SI_RunHealth_DcrName = 'dcr-si-run-health'; SI_SchemaCatalogDcr = 'dcr-si-schema-catalog'; SI_AssetTagActivityDcr = 'dcr-si-assettag-activity'
        SI_Endpoint_DcrName = 'dcr-si-endpoint-profile'; SI_Azure_DcrName = 'dcr-si-azure-profile'; SI_Identity_DcrName = 'dcr-si-identity-profile'; SI_PublicIp_DcrName = 'dcr-si-publicip-profile'
        SI_StorageAccount = (& $iv 'StorageAccountName'); SI_StorageResourceGroup = (& $iv 'StorageResourceGroupName')
        SI_Sinks_Endpoint = @('LA', 'Excel'); SI_Sinks_Identity = @('LA', 'Excel'); SI_Sinks_Azure = @('LA', 'Excel'); SI_Sinks_PublicIp = @('LA', 'Excel')
        SendToLogAnalytics = $false
        SI_ActiveStaleDays = 30; SI_ForceFullRun = $true
        RiskAnalysis_Summary_Override = $true; RiskAnalysis_Detailed_Override = $false
        AutoBucketCount = $true; AutoBucketMax = 1024; AutoBucketCache = $true; OverwriteXlsx = $true
    }
    foreach ($e in 'Endpoint', 'Identity', 'Azure', 'PublicIp') { $t["SI_AssetLimit_$e"] = 0; $t["SI_ForceFullRun_$e"] = $true }
    if ($v['securityWorkspaceId']) { $t['SI_DefenderWorkspaceResourceId'] = [string]$v['securityWorkspaceId'] }
    if ([bool]$v['aiClassification']) {
        $t['OpenAI_endpoint'] = [string]$v['openAiEndpoint']; $t['OpenAI_deployment'] = [string]$v['openAiDeployment']
        $t['OpenAI_apiVersion'] = '2025-01-01-preview'; $t['OpenAI_MaxTokensPerRequest'] = 16384; $t['MaxAiSpendPerRun'] = 4; $t['BuildSummaryByAI'] = $true
    }
    if ([string]$v['mailMode'] -eq 'smtp') {
        $to = @(Get-SIInstallMailRecipients -Ctx $Ctx)
        $port = [int]$v['smtpPort']
        $t['SendMail'] = $true; $t['SmtpServer'] = [string]$v['smtpServer']; if ($port) { $t['SmtpPort'] = $port }
        if ([string]$v['smtpUser']) { $t['SMTPUser'] = [string]$v['smtpUser'] }; if ([string]$v['smtpFrom']) { $t['SMTPFrom'] = [string]$v['smtpFrom'] }
        $t['SMTP_UseSSL'] = -not ($port -eq 25)
        if ($to.Count) { $t['MailTo'] = $to; foreach ($k in 'RiskAnalysis_Detailed', 'Mail_SecurityInsight_Detailed', 'RiskAnalysis_Summary', 'Mail_SecurityInsight_Summary') { $t["${k}_SendMail"] = $true; $t["${k}_To"] = $to } }
    }
    # an empty value says nothing: left out (the catalog default applies)
    $out = [ordered]@{}
    foreach ($k in $t.Keys) { $x = $t[$k]; if ($null -eq $x -or ($x -is [string] -and -not $x.Trim())) { continue }; $out[$k] = $x }
    $out
}

function Update-SIInstallConfigFile {
    <#
        DATA-SI3-B004 (framework DATA-IN-SQL-1): the install's settings as a TABLE (Ctx.Cache['installSettings']) -- NEVER a
        file. The base (Get-SIInstallBaseSettings) with the guided install's own answers laid over it (they win). The table
        goes to Bootstrap (-Settings) and, once the database step made the database (the 'pro-settings' step), into cfg.Setting
        through the import's guard (Write-SIInstallSettingsToDatabase: a value someone changed in the web app since is KEPT).
        Every later call (the web app's and the updater's names) writes again. -BlockOnly: accepted (the old file's two parts).
    #>
    param([Parameter(Mandatory)]$Ctx, [switch]$BlockOnly)
    $v = $Ctx.Values
    $s = [ordered]@{}
    foreach ($k in (Get-SIInstallBaseSettings -Ctx $Ctx).GetEnumerator()) { $s[$k.Key] = $k.Value }
    $s['SI_InstallId'] = $Ctx.InstallId
    # the install's own answers win over anything above: a value never moves the subscription, the region or the sign-in
    $s['SI_AzSubscriptionId'] = [string]$v['subscriptionId']; $s['SI_Bootstrap_SubscriptionId'] = [string]$v['subscriptionId']
    $s['SI_Location'] = [string]$v['location']; $s['AutomationFramework'] = $false
    $s['SI_KeyVaultName'] = $Ctx.Names.KeyVault
    $s['SI_AuthMethod'] = 'ManagedIdentity'; $s['SI_Bootstrap_UseManagedIdentity'] = $true
    $s['SI_Bootstrap_ManagedIdentityName'] = $Ctx.Names.ManagedIdentity
    $s['SI_Bootstrap_IdentityReaderScopes'] = @(Get-SIInstallReaderScopes -Values $v)
    # the container hosting (DATA-SI3-B004: recorded in the database, never a file -- Invoke-SIContainerUpdate and Upgrade-SIToPro read it there)
    $s['SI_Bootstrap_ResourceGroupName'] = $Ctx.Names.ResourceGroup; $s['SI_Bootstrap_Location'] = [string]$v['location']
    if ($Ctx.Names.Acr) { $s['SI_Bootstrap_AcrName'] = $Ctx.Names.Acr }
    if ($Ctx.Names.ContainerEnv) { $s['SI_Bootstrap_EnvName'] = $Ctx.Names.ContainerEnv }
    # CR5 step 2 (#655) / #1755: the tagging identity is ALWAYS named, so Bootstrap, the web app's permission fix (Get
    # Started) and every later setup run find the install's own identity by its setting -- never a shipped default
    $tagName = Get-SISetupComponentName -Names $Ctx.Names -Key TaggingIdentity
    if ("$tagName".Trim()) { $s['SI_Bootstrap_TaggingIdentityName'] = $tagName }
    # #306: the daily pipeline's start time and time zone -- the default 23:30 in the local time of the install's Azure region
    # (owner 2026-10-15; a region not known: Danish time, said once); a time the customer chose, in the zone they gave
    # (pre-filled from this machine)
    $ps = Get-SIInstallPipelineSchedule -StartAnswer ([string]$v['pipelineStartTime']) -ZoneAnswer ([string]$v['pipelineTimeZone']) -Region ([string]$v['location'])
    $s['SI_Pipeline_StartTime'] = $ps.StartTime
    $s['SI_Pipeline_TimeZone'] = $ps.TimeZone
    if ($ps.Line -and -not $Ctx.Facts['nightlyRegionSaid']) { Write-SIInstallConsole -Ctx $Ctx -Text $ps.Line -Color Yellow; $Ctx.Facts['nightlyRegionSaid'] = $true }
    # MAIL-1: how every mail is sent (install parameter mailMode; the older 'mail' bool maps to smtp / none)
    $mm = if ([string]$v['mailMode']) { [string]$v['mailMode'] } else { 'none' }
    $s['SI_Mail_Mode'] = $mm
    if ($mm -eq 'sharedMailbox') {
        $box = Get-SIInstallMailbox -Ctx $Ctx
        if ($box) { $s['SI_Mail_From'] = $box }
        if ([string]$Ctx.Facts['userPrincipalName'] -and [string]$Ctx.Facts['userPrincipalName'] -ne $box -and -not (Test-SIInstallSignedInAsApp -Ctx $Ctx)) { $s['SI_Mail_ProbeMailbox'] = [string]$Ctx.Facts['userPrincipalName'] }
        $to = @(Get-SIInstallMailRecipients -Ctx $Ctx)
        if ($to.Count) { $s['SendMail'] = $true; $s['MailTo'] = $to; $s['RiskAnalysis_Summary_SendMail'] = $true; $s['RiskAnalysis_Summary_To'] = $to; $s['RiskAnalysis_Detailed_SendMail'] = $true; $s['RiskAnalysis_Detailed_To'] = $to }
    }
    if ($Ctx.Facts['identityClientId']) { $s['SI_ManagedIdentityClientId'] = [string]$Ctx.Facts['identityClientId']; $s['SI_SPN_ManagedIdentityClientId'] = [string]$Ctx.Facts['identityClientId'] }
    if (($Ctx.Data -or $Ctx.Pro) -and (Get-Command -Name Get-SIInstallProConfigSettings -ErrorAction SilentlyContinue)) {
        $pro = Get-SIInstallProConfigSettings -Ctx $Ctx
        foreach ($k in $pro.Keys) { $s[$k] = $pro[$k] }
    }
    $Ctx.Cache['installSettings'] = $s
    # once the database holds its tables, every update of the table goes there too (the import's guard keeps a web app change)
    if ($Ctx.Cache['settingsInDatabase']) { $null = Write-SIInstallSettingsToDatabase -Ctx $Ctx }
}

function ConvertTo-SIInstallPlainTable {
    <# PURE. An ordered table as a plain hashtable (a script parameter typed [hashtable]). #>
    param([System.Collections.IDictionary]$Table)
    $h = @{}; if ($Table) { foreach ($k in @($Table.Keys)) { $h[[string]$k] = $Table[$k] } }; $h
}

function Get-SIInstallSettingTable {
    <# DATA-SI3-B004. The install's settings table (Update-SIInstallConfigFile), built once per run when not yet built. #>
    param([Parameter(Mandatory)]$Ctx)
    if (-not $Ctx.Cache.Contains('installSettings')) { Update-SIInstallConfigFile -Ctx $Ctx }
    $Ctx.Cache['installSettings']
}

function Get-SIInstallSettingRows {
    <#
        DATA-SI3-B004. PURE. The rows of -Table the settings import writes (cfg.Setting, scope solution): only catalog settings,
        never a secret (a secret is a Key Vault reference, set where it belongs), never a value the catalog's own check refuses
        (listed in Skipped with why -- the step says it). @{ Rows (Name; Scope; Value; Source); Skipped (Name; Reason) }.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Table, [Parameter(Mandatory)][object[]]$Catalog)
    $byName = @{}; foreach ($c in $Catalog) { if ($c -and $c.name) { $byName[[string]$c.name] = $c } }
    $rows = New-Object System.Collections.Generic.List[object]; $skip = New-Object System.Collections.Generic.List[object]
    foreach ($k in $Table.Keys) {
        $name = [string]$k
        if (-not $byName.ContainsKey($name)) { continue }   # not a setting: a name of the install (the record, the pointer) or retired
        $c = $byName[$name]
        if ($c.PSObject.Properties['secret'] -and [bool]$c.secret) { $skip.Add([pscustomobject]@{ Name = $name; Reason = 'a secret -- set as a Key Vault reference' }); continue }
        $why = ''
        if (Get-Command -Name Test-SISettingValue -ErrorAction SilentlyContinue) { $why = [string](Test-SISettingValue -Setting $c -Value $Table[$k]) }
        if ($why) { $skip.Add([pscustomobject]@{ Name = $name; Reason = $why }); continue }
        $rows.Add([pscustomobject]@{ Name = $name; Scope = 'solution'; Value = $Table[$k]; Source = 'the guided install'; Line = $null })
    }
    [pscustomobject]@{ Rows = $rows.ToArray(); Skipped = $skip.ToArray() }
}

function Write-SIInstallSettingsToDatabase {
    <#
        DATA-SI3-B004 / DATA-SI3-019: the install's settings table into cfg.Setting through the ONE import writer with its guard
        (Invoke-SIProImportWrites): no row = written; the same = nothing; last written by an import = rewritten; changed by
        anyone else since (a person in the web app, the updater) = KEPT, said in one line each. The writer is '<who> (import)'.
        Also the install record (cfg.InstallState 'InstallNames': the identity, the updater job, the identity ledger, the web
        app's sign-in app) and -- DATA-SI3-030 -- the recorded edition (cfg.InstallEditionSet, one way). As the person installing
        (Use-SIInstallUserSqlToken). -CreateSchema: the cfg schema first (the ONE apply every path uses; idempotent) -- the
        settings step. Returns the import's result. A database that cannot be read throws: nothing written blind.
    #>
    param([Parameter(Mandatory)]$Ctx, [switch]$CreateSchema)
    $tbl = Get-SIInstallSettingTable -Ctx $Ctx
    $root = [string]$Ctx.SIRoot
    foreach ($f in @('engine/pro-settings/SI-ProSettings.ps1', 'engine/pro-settings/SI-ProSettingWrite.ps1', 'engine/_shared/SI-InstallEdition.ps1', 'setup/_shared/SI-SetupInstallTarget.ps1')) { . ([IO.Path]::Combine($root, $f)) }
    $cat = @(([IO.File]::ReadAllText([IO.Path]::Combine($root, 'config', 'settings.catalog.locked.json')) | ConvertFrom-Json).settings)
    $plan = Get-SIInstallSettingRows -Table $tbl -Catalog $cat
    foreach ($x in @($plan.Skipped)) { Write-SIInstallConsole -Ctx $Ctx -Text ('      setting {0} not written: {1}' -f $x.Name, $x.Reason) -Color Yellow }
    $who = if ([string]$Ctx.Facts['userPrincipalName']) { [string]$Ctx.Facts['userPrincipalName'] } else { 'setup' }
    $srv = Get-SIInstallSqlFqdn -Ctx $Ctx; $db = $script:SIInstallProDatabase
    $res = $null
    # (tests: Seams.SettingsDb stands for the database writes -- the same rows, names and edition, recorded instead of sent)
    $sdb = $null; try { if ($Ctx.Seams -is [System.Collections.IDictionary] -and $Ctx.Seams.Contains('SettingsDb')) { $sdb = $Ctx.Seams['SettingsDb'] } } catch { $sdb = $null }
    if ($sdb) {
        return (& $sdb ([pscustomobject]@{ Server = $srv; Database = $db; Rows = @($plan.Rows); CreateSchema = [bool]$CreateSchema; By = ('{0} (import)' -f $who)
                    Edition = $(if ([string]$Ctx.Edition -eq 'pro') { 'pro' } else { 'community' }); ManagedIdentityName = [string]$tbl['SI_Bootstrap_ManagedIdentityName']
                    UpdaterJob = [string]$tbl['SI_Bootstrap_UpdaterJob']; Table = $tbl }))
    }
    Use-SIInstallUserSqlToken -Ctx $Ctx -Action {
        $store = New-SISetupSqlStore -Server $srv -Database $db -Token { [string](& $global:SI_InstallTokenProvider 'https://database.windows.net/') }   # the provider Use-SIInstallUserSqlToken sets for this -Action (the person installing); no closure (#564)
        if ($CreateSchema) {
            . ([IO.Path]::Combine($root, 'engine', 'pro-settings', 'SI-ProSchema.ps1'))
            $applied = Invoke-SIProSchemaApply -SIRoot $root -Invoke $store.Invoke -Names settings -Log { param($m) Write-SIInstallConsole -Ctx $Ctx -Text ('      ' + $m) -Color Gray }
            if ($applied.Action -ne 'applied') { throw ("the cfg schema was not applied: {0}" -f $applied.Reason) }
        }
        # 3.1.115 review 2 (L3): a database of an install in ANOTHER place stops here, before the first setting is written
        $hostNames = (Get-SIInstallWiringNamesFrom -Table $tbl) + (Get-SIInstallTopologyNamesFrom -Table $tbl)   # DATA-SI3-043: + the topology
        $null = Assert-SIInstallTopologyPlace -Store $store -Names $hostNames
        $script:SIInstallImportResult = Invoke-SIProImportWrites -Store $store -Entity setting -Rows @($plan.Rows) -Catalog $cat -By ('{0} (import)' -f $who)
        foreach ($k in @($script:SIInstallImportResult.Kept)) { if ($k.PSObject.Properties['Text'] -and $k.Text) { Write-SIInstallConsole -Ctx $Ctx -Text ('      kept: {0}' -f $k.Text) -Color Gray } }
        $hosting = Save-SIContainerHostingSql -Store $store -By ('setup: guided install ({0})' -f $who) -Catalog $cat -ManagedIdentityName ([string]$tbl['SI_Bootstrap_ManagedIdentityName']) -UpdaterJob ([string]$tbl['SI_Bootstrap_UpdaterJob']) `
                    -Names $hostNames
        foreach ($hl in @($hosting.Lines | Where-Object { $_ -like '* changed: *' })) { Write-SIInstallConsole -Ctx $Ctx -Text ('      ' + $hl) -Color Yellow }
        # DATA-SI3-030: the edition this install IS -- recorded once, one way (community -> pro); never back
        $ed = if ([string]$Ctx.Edition -eq 'pro') { 'pro' } else { 'community' }
        try {
            $er = Set-SIRecordedEdition -Store $store -Edition $ed -SetBy ('setup: guided install ({0})' -f $who) -Reason 'the edition chosen at install' -Evidence @{ answer = $ed; licence = [bool]$Ctx.LicencePath }
            if ($er.Outcome -eq 'Upgraded') { Write-SIInstallConsole -Ctx $Ctx -Text '      edition: this install is now recorded as SecurityInsight Pro.' -Color Yellow }
        } catch {
            # a Pro install is never recorded back as Community: the procedure refuses it, and the install says so
            Write-SIInstallConsole -Ctx $Ctx -Text ('      edition: kept as recorded ({0})' -f $_.Exception.Message) -Color Yellow
        }
        # SecurityInsight's own list of vulnerability tickets, there before the first run: the update's own step (9k), the same call.
        # Its place is no setting, so the import above cannot write it. Never fails the install (the call never throws).
        if ($ed -eq 'pro') {
            . ([IO.Path]::Combine($root, 'setup', '_shared', 'SI-OwnSqlConnector.ps1'))
            $own = Invoke-SIOwnSqlConnectorOn -Sql $store.Invoke -Server $srv -Database $db -By ('setup: guided install ({0})' -f $who)
            foreach ($l in @($own.Lines)) { Write-SIInstallConsole -Ctx $Ctx -Text ('      ' + $l) -Color $(if ($own.Action -in 'created', 'changed') { 'Gray' } else { 'Yellow' }) }
        }
    }
    $res = $script:SIInstallImportResult; $script:SIInstallImportResult = $null
    $res
}
function Get-SIInstallFlowStartBody {
    <#
        PURE. The body of ARM's Container Apps job /start for ONE execution: the job's own container (name, image, command,
        args, cpu / memory) and ITS environment -- every variable kept, secret references included -- with -Env added or
        replacing a variable of the same name. Never only the new variables: an execution template REPLACES the container's
        environment.
    #>
    param([Parameter(Mandatory)]$Container, [System.Collections.IDictionary]$Env = @{})
    $vars = New-Object System.Collections.Generic.List[object]
    foreach ($e in @(Get-SIInstallProp $Container 'env')) {
        if (-not $e) { continue }
        $n = [string](Get-SIInstallProp $e 'name')
        if (-not $n -or $Env.Contains($n)) { continue }
        $sr = [string](Get-SIInstallProp $e 'secretRef')
        if ($sr) { $vars.Add([ordered]@{ name = $n; secretRef = $sr }) } else { $vars.Add([ordered]@{ name = $n; value = [string](Get-SIInstallProp $e 'value') }) }
    }
    foreach ($k in $Env.Keys) { $vars.Add([ordered]@{ name = [string]$k; value = [string]$Env[$k] }) }
    $c = [ordered]@{ name = [string](Get-SIInstallProp $Container 'name'); image = [string](Get-SIInstallProp $Container 'image'); env = $vars.ToArray() }
    $cmd = @(Get-SIInstallProp $Container 'command' | Where-Object { $null -ne $_ }); if ($cmd.Count) { $c.command = $cmd }
    $arg = @(Get-SIInstallProp $Container 'args' | Where-Object { $null -ne $_ }); if ($arg.Count) { $c.args = $arg }
    $res = Get-SIInstallProp $Container 'resources'
    if ($res) { $c.resources = [ordered]@{ cpu = Get-SIInstallProp $res 'cpu'; memory = [string](Get-SIInstallProp $res 'memory') } }
    [ordered]@{ containers = @($c) }
}

function Get-SIInstallDirectoryHandoff {
    <#
        What the install needs from Microsoft Entra ID that the signed-in person's -DirectoryRoles (role template ids; neither
        Privileged Role Administrator nor Global Administrator) do not allow, each with what is so until it is done:
          the database's administrator group -- only when the install would make it (none given, none there of its name);
          the web app's sign-in consent for the organisation -- only with the web app, and without a role that can consent.
        Reads only. A group that could not be looked for is not named. Never throws.
    #>
    param([Parameter(Mandatory)]$Ctx, [AllowEmptyCollection()][string[]]$DirectoryRoles = @())
    if (($Ctx.Data -or $Ctx.Pro) -and (Get-Command -Name Get-SIInstallSupportAppAdminGroupId -ErrorAction SilentlyContinue)) {
        $there = $true; try { $there = [bool][string](Get-SIInstallSupportAppAdminGroupId -Ctx $Ctx) } catch { }
        if (-not $there) { 'the group that administers the database (a Privileged Role Administrator or Global Administrator creates it; until then the person who makes the database server is its administrator); with the group, ' + (Get-SIInstallAdminGroupUpdaterText -Names $Ctx.Names -Short) }
    }
    if ([bool]$Ctx.Values['webApp'] -and -not @($DirectoryRoles | Where-Object { $script:SIInstallConsentAdminRoles -contains $_ }).Count) {
        'the web app''s sign-in consent for the whole organisation (a Cloud Application Administrator, Application Administrator, Privileged Role Administrator or Global Administrator gives it; until then the first sign-in can say "Approval required")'
    }
}

function Get-SIInstallStepTable {
    $t = @{}

    $t['preflight-signin'] = {
        param($ctx)
        $tid = [string]$ctx.Values['tenantId']; $sub = [string]$ctx.Values['subscriptionId']
        # A hand-over and an Invardia Support session (same tenant) are used as they are. A PERSON's own sign-in left in this
        # PowerShell session -- also the launcher's -- was set aside before this run (Get-SIInstallIsolatedGlobalNames, owner rule
        # 2026-11-03), so the install signs the person in itself: Azure Cloud Shell with no prompt, a workstation in the browser.
        $c = $null; try { $c = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SISetupAzureContext' } catch { }
        $cTid = [string](Get-SIInstallProp (Get-SIInstallProp $c 'Tenant') 'Id')
        $signedInNow = $false
        # #876: a FRESH hand-over from the installation page (SI_HANDOFF_TOKENS) always replaces an earlier sign-in of this
        # process (a resume in the same shell) -- an Invardia Support session in the shell still wins (Connect-SISetupAzure)
        $freshHandoff = [bool]("$([Environment]::GetEnvironmentVariable('SI_HANDOFF_TOKENS'))".Trim())
        if (-not $c -or -not (Get-SIInstallProp $c 'Account') -or ($cTid -and $tid -and $cTid -ne $tid) -or $freshHandoff) {
            $ca = [ordered]@{ TenantId = $tid; SubscriptionId = $sub; ErrorAction = 'Stop' }
            if ($freshHandoff) { $ca['Force'] = $true }
            # INSTALL-HANDOFF: the install's Invardia Support app is the ONLY application whose handed-over token is taken
            $supApp = "$($ctx.Values['supportAppId'])".Trim()
            if ($supApp) { $ca['SupportAppId'] = @($supApp) }
            $again = Get-SIInstallSignInAgainText
            if ($again) { Write-SIInstallConsole -Ctx $ctx -Text $again -Color 'Yellow' }
            try { $c = Invoke-SIInstallAz -Ctx $ctx -Command 'Connect-SISetupAzure' -Arguments $ca }
            catch {
                $why = "$($_.Exception.Message)"
                if ($freshHandoff) {
                    # review L-c: a reason CODE + the audience names, never the exception's text
                    $hsum = Get-Variable -Scope Global -Name SI_SetupSignInSummary -ValueOnly -ErrorAction Ignore
                    $aud = if ($hsum -is [hashtable] -and $hsum.Refused -is [hashtable]) { @($hsum.Refused.Keys) } else { @() }
                    Send-SIInstallSignInEvent -Ctx $ctx -Failed -Code 'handoff-refused' -Audiences $aud
                }
                throw (New-SIInstallFailure -Message ('The Azure sign-in did not complete: {0}' -f $why) `
                    -ActionText 'Run the same command again and complete the sign-in (in Azure Cloud Shell it is automatic; on a workstation a browser window opens):' -Command $ctx.ResumeCommand)
            }
            $signedInNow = $true
        }
        if (-not $c -or -not (Get-SIInstallProp $c 'Account')) {
            throw (New-SIInstallFailure -Message 'You are not signed in to Azure in this PowerShell session.' -ActionText 'Run the same command again: it signs you in (in Azure Cloud Shell automatically, on a workstation in the browser).' -Command $ctx.ResumeCommand)
        }
        $acct = Get-SIInstallProp $c 'Account'
        $ctx.Facts['account'] = [string](Get-SIInstallProp $acct 'Id'); $ctx.Facts['accountType'] = [string](Get-SIInstallProp $acct 'Type')
        # #524: the Invardia support app, through the support session's TOKENS (Get-InvardiaSupportToken; SignInMethod
        # 'Support', app + tenant read from the token) -- an app is fine here: the operator chose that session on purpose.
        # #524: an existing Azure session of the process (the old 'AzContext' mode) is never used; any other app is refused.
        $ctx.Facts['signInMethod'] = [string](Get-SIInstallProp $c 'SignInMethod')
        # SQLADMIN-SUPPORT-NEVER-1 (3.1.99): never as the Invardia Support app -- said here, before anything is created
        $supNo = if (Get-Command -Name Get-SIInstallSupportAppRefusal -ErrorAction SilentlyContinue) { Get-SIInstallSupportAppRefusal -Ctx $ctx } else { '' }
        if ($supNo) { throw (New-SIInstallFailure -Message $supNo -ActionText 'Run the same command signed in as a person who has the rights at the customer (Owner of the subscription), outside the Invardia Support session. This opens again when the install does its database steps through its own job.' -Command $ctx.ResumeCommand) }
        $sessionText = $null
        if ($ctx.Facts['signInMethod'] -eq 'Handoff') {
            # #876: the sign-in the installation page handed over (SI_HANDOFF_TOKENS) -- nothing was signed in here. Every
            # token the install needs must be in it, for long enough to start: said now, before anything is created.
            $who = if (Test-SIInstallSignedInAsApp -Ctx $ctx) { 'the application {0}' -f $ctx.Facts['account'] } else { [string]$ctx.Facts['account'] }
            $sessionText = 'Using the sign-in handed over by the installation page ({0}, tenant {1}) -- nothing is signed in here' -f $who, [string](Get-SIInstallProp (Get-SIInstallProp $c 'Tenant') 'Id')
            # review L-c (3.1.91): an APPLICATION's hand-over is taken only from the install answer's Invardia Support app -- also
            # when the sign-in was made before the installer ran (the launcher): another app id = refused, one plain line
            if (Test-SIInstallSignedInAsApp -Ctx $ctx) {
                $wantApp = "$($ctx.Values['supportAppId'])".Trim().ToLowerInvariant()
                $isApp_ = ([string]$ctx.Facts['account']).Trim().ToLowerInvariant()
                if (-not $wantApp -or $isApp_ -ne $wantApp) {
                    Send-SIInstallSignInEvent -Ctx $ctx -Failed -Code 'token-refused' -Audiences @('https://management.azure.com/')
                    throw (New-SIInstallFailure -Message ('The sign-in handed over by the installation page is an application''s ({0}), but {1}. Nothing was changed.' -f $(if ($isApp_.Length -gt 8) { $isApp_.Substring(0, 8) + '...' } else { $isApp_ }), $(if ($wantApp) { 'this installation''s Invardia Support app is another one' } else { 'this installation names no Invardia Support app' })) `
                        -ActionText 'Restart the install from the installation page of this installation (the install resumes where it stopped):' -Command $ctx.ResumeCommand)
                }
            }
            $hc = Get-SIInstallHandoffCheck -Ctx $ctx
            if (@($hc.Refused).Count) {
                Send-SIInstallSignInEvent -Ctx $ctx -Failed -Code 'token-refused' -Audiences @($hc.RefusedAudiences)
                throw (New-SIInstallFailure -Message ('The sign-in handed over by the installation page cannot be used for {0}. Nothing was changed.' -f (@($hc.Refused) -join '; ')) `
                    -ActionText 'Restart the install from the installation page with a fresh code (the install resumes where it stopped):' -Command $ctx.ResumeCommand)
            }
            if ($hc.Missing.Count) {
                Send-SIInstallSignInEvent -Ctx $ctx -Failed -Code 'token-missing' -Audiences @($hc.Missing)
                throw (New-SIInstallFailure -Message ('The sign-in handed over by the installation page holds no token for {0}, which the install needs. Nothing was changed.' -f ($hc.Missing -join ', ')) `
                    -ActionText 'Restart the install from the installation page with a hand-over that includes these (the install resumes where it stopped):' -Command $ctx.ResumeCommand)
            }
            if ($hc.Expired.Count) {
                Send-SIInstallSignInEvent -Ctx $ctx -Failed -Code 'token-expiring' -Audiences @($hc.Expired)
                throw (New-SIInstallFailure -Message ((Get-SIHandoffExpiredText -Resource '') + ' Nothing was changed.') -ActionText 'Get a fresh code on the installation page, then run:' -Command $ctx.ResumeCommand)
            }
            if (Test-SIInstallSignedInAsApp -Ctx $ctx) {
                $miss = @(Get-SIInstallSupportMissingRoles -Ctx $ctx)
                if ($miss.Count) {
                    throw (New-SIInstallFailure -Message ('The application the install runs as cannot set SecurityInsight up in this tenant: its Microsoft Graph permissions lack {0}. Nothing was changed.' -f ($miss -join ', ')) `
                        -ActionText 'Give the application these Microsoft Graph application permissions (an administrator of the tenant), then run the same command again:' -Command $ctx.ResumeCommand)
                }
            }
        }
        if ($ctx.Facts['signInMethod'] -eq 'Support') {
            $sessionText = 'Signed in as the Invardia support app {0} for tenant {1}' -f $ctx.Facts['account'], [string](Get-SIInstallProp (Get-SIInstallProp $c 'Tenant') 'Id')
            # #564 (Invardia, customer I 2026-10-10): the support app must have SETUP access before anything is written -- never a
            # half-done install. Its Microsoft Graph token's roles claim must hold the two permissions the grants need.
            $miss = @(Get-SIInstallSupportMissingRoles -Ctx $ctx)
            if ($miss.Count) {
                throw (New-SIInstallFailure -Message ('The Invardia support app has no Setup access in this tenant: its Microsoft Graph permissions lack {0}. Nothing was changed.' -f ($miss -join ', ')) `
                    -ActionText 'The support app needs Setup access: re-run New-InvardiaSupportApp -Access Setup in this tenant (an admin of the tenant), then run the same command again:' -Command $ctx.ResumeCommand)
            }
            # An Invardia Support session is accepted for ITS environment only: the install's tenant and subscription must be
            # the ones it was opened for. (#521: no az CLI profile is involved any more -- every call takes the session's tokens.)
            if ($env:INVARDIA_SUPPORT_ENVIRONMENT -and $ctx.Facts['accountType'] -ne 'User') {
                $why = @()
                if ($env:INVARDIA_SUPPORT_TENANT -and $tid -and $env:INVARDIA_SUPPORT_TENANT -ne $tid) { $why += ('the support session is for tenant {0}, the install is for {1}' -f $env:INVARDIA_SUPPORT_TENANT, $tid) }
                $subs = @(([string]$env:INVARDIA_SUPPORT_SUBSCRIPTIONS) -split '[,;\s]+' | Where-Object { $_ })
                if ($subs.Count -and $sub -and $subs -notcontains $sub) { $why += ('subscription {0} is not one the support session was opened for ({1})' -f $sub, ($subs -join ', ')) }
                if ($why.Count) {
                    throw (New-SIInstallFailure -Message ('The Invardia Support session ({0}) does not match this install: {1}.' -f $env:INVARDIA_SUPPORT_ENVIRONMENT, ($why -join '; ')) `
                        -ActionText 'Connect to the customer''s own support environment (Connect-InvardiaSupport -Environment <handle> -Reason ''<why>'' or -Ticket <id>) in this shell, then run the same command again:' -Command $ctx.ResumeCommand)
                }
            }
        }
        if ($ctx.Facts['accountType'] -and $ctx.Facts['accountType'] -ne 'User' -and -not $sessionText) {
            throw (New-SIInstallFailure -Message ('The guided install runs as a person, but this PowerShell session is signed in to Azure as an app or a managed identity ({0}).' -f $ctx.Facts['account']) `
                -ActionText 'Open a new PowerShell session (or Azure Cloud Shell) as yourself and run the same command again: it signs you in.' -Command $ctx.ResumeCommand)
        }
        # framework INSTALL-HANDOFF: ONE progress event 'signin' says how the install signed in (source + audience names only)
        Send-SIInstallSignInEvent -Ctx $ctx
        # #521: nothing else to sign in -- the install calls no az CLI; every Azure call uses this one sign-in.
        if ($sessionText) {
            # the web app's sign-in permissions are consented to for the organisation by the install -- said NOW when the
            # support app cannot do that (a warning, never a stop: the web app step then says what an administrator does)
            if (($ctx.Data -or $ctx.Pro) -and [bool]$ctx.Values['webApp'] -and -not (Test-SIInstallSupportCanConsent -Ctx $ctx)) {
                $ctx.Facts['supportCannotConsent'] = $true
                return (New-SIInstallResult -State 'warning' -Message ($sessionText + '. It cannot consent to the web app''s sign-in permissions for the organisation (its Microsoft Graph permissions lack DelegatedPermissionGrant.ReadWrite.All): in a tenant that does not let users consent, the first sign-in to the web app will say "Approval required" until an administrator grants admin consent. The install goes on and says so again at the web app step.') `
                    -Action ([ordered]@{ text = 'Nothing to do now. To avoid it, give the support app that permission before the install (New-InvardiaSupportApp -Access Setup, by an admin of the tenant).'; command = $null }))
            }
            return (New-SIInstallResult -Message ($sessionText + '.'))
        }
        New-SIInstallResult -Message ('{0} to Azure (as a person).' -f $(if ($signedInNow) { 'Signed in' } else { 'Already signed in' }))
    }

    $t['preflight-target'] = {
        param($ctx)
        $tid = [string]$ctx.Values['tenantId']; $sub = [string]$ctx.Values['subscriptionId']
        $cannotOpen = New-SIInstallFailure -Message ('Your account cannot open subscription {0} in tenant {1}.' -f $sub, $tid) `
            -ActionText 'Sign in with an account that has access to it (a new PowerShell session, or Azure Cloud Shell as that account), then run the same command again:' -Command $ctx.ResumeCommand
        $s = $null
        try {
            $null = Invoke-SIInstallAz -Ctx $ctx -Command 'Set-SIAzContext' -Arguments ([ordered]@{ Tenant = $tid; Subscription = $sub; ErrorAction = 'Stop' })
            $s = @(Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIAzSubscription' -Arguments ([ordered]@{ SubscriptionId = $sub; TenantId = $tid; ErrorAction = 'Stop' })) | Select-Object -First 1
        } catch { throw $cannotOpen }
        if (-not $s) { throw $cannotOpen }
        if ([string](Get-SIInstallProp $s 'State') -and [string](Get-SIInstallProp $s 'State') -ne 'Enabled') {
            throw (New-SIInstallFailure -Message ('Subscription {0} is {1}, not enabled.' -f $sub, (Get-SIInstallProp $s 'State')) -ActionText 'Choose an enabled subscription in the wizard.')
        }
        if ($ctx.Edition -eq 'pro') {
            if (-not $ctx.Pro) {
                # framework INSTALL-1: the Pro launcher installs the PUBLIC package (no Pro-only files) WITHOUT a licence -- the
                # whole environment, nothing runs; the Pro parts arrive with the licence through the updater. Only a licence
                # FILE given to a package without the Pro steps is refused (it cannot be installed here).
                if (-not $ctx.AwaitLicence) {
                    throw (New-SIInstallFailure -Message 'This package is the Community edition, but the install was given a SecurityInsight Pro licence.' -ActionText 'Start the install from your installation page on invardia.com: it downloads the Pro package.')
                }
            } else {
                $null = & $ctx.ProSteps['preflight-licence'] $ctx
            }
        }
        New-SIInstallResult -Message ('Tenant {0}, subscription {1}.' -f $tid, $sub)
    }

    $t['preflight-rights'] = {
        param($ctx)
        $v = $ctx.Values; $sub = [string]$v['subscriptionId']; $rg = $ctx.Names.ResourceGroup
        $me = $null
        if ([string]$ctx.Facts['accountType'] -and [string]$ctx.Facts['accountType'] -ne 'User') {
            # #524: the Invardia support app -- its object id comes from its own token (#876: a handed-over application
            # sign-in likewise: the token's oid IS the service principal's object id)
            if ([string]$ctx.Facts['signInMethod'] -in 'Support', 'Handoff') {
                $oidApp = $null; try { $oidApp = [string](Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SISetupSignedInObjectId') } catch { }
                if ($oidApp) { $me = [pscustomobject]@{ Id = $oidApp; UserPrincipalName = [string]$ctx.Facts['account'] } }
            }
        }
        else { try { $me = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIGraphUser' -Arguments ([ordered]@{ SignedIn = $true; ErrorAction = 'Stop' }) } catch { } }
        if (-not $me -or -not (Get-SIInstallProp $me 'Id')) {
            throw (New-SIInstallFailure -Message 'Your account could not be read from Microsoft Entra ID. The guided install runs as a signed-in user.' `
                -ActionText 'Open a new PowerShell session (or Azure Cloud Shell) as yourself -- a user, not an app -- and run the same command again: it signs you in.' -Command $ctx.ResumeCommand)
        }
        $oid = [string](Get-SIInstallProp $me 'Id'); $ctx.Facts['userObjectId'] = $oid
        $ctx.Facts['userPrincipalName'] = [string](Get-SIInstallProp $me 'UserPrincipalName')
        $subId = '/subscriptions/{0}' -f $sub; $rgId = '{0}/resourceGroups/{1}' -f $subId, $rg
        # what the person holds in the subscription, directly AND through their groups
        # GRANT-READ-1 (3.0.34): a refusal (401 / 403) to read the subscription's role assignments is "not known", never a
        # stop: what applies at the resource group is then read there (it lists what is inherited from above, too); a
        # refusal at the resource group itself still stops
        $readAssigned = {
            param([string]$Scope)
            try { [pscustomobject]@{ Ok = $true; Items = @(Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIRoleAssignmentAssignedTo' -Arguments ([ordered]@{ ObjectId = $oid; Scope = $Scope; ErrorAction = 'SilentlyContinue' })) } }
            catch {
                if ((Get-SIGrantRefusalOutcome -Message ([string]$_.Exception.Message) -Scope $Scope -OwnScopes @($rgId)) -ne 'not-known') { throw }
                [pscustomobject]@{ Ok = $false; Items = @() }
            }
        }
        $subRead = & $readAssigned $subId
        $all = @($subRead.Items)
        if (-not $subRead.Ok) { $all = @((& $readAssigned $rgId).Items) }
        $isAncestor = { param($scope, $of) $s = "$scope".TrimEnd('/').ToLowerInvariant(); $o = "$of".ToLowerInvariant(); ($s -eq '' -or $o -eq $s -or $o.StartsWith($s + '/') -or $s -like '/providers/microsoft.management/managementgroups/*') }
        $atRg  = @($all | Where-Object { & $isAncestor (Get-SIInstallProp $_ 'Scope') $rgId } | ForEach-Object { [string](Get-SIInstallProp $_ 'RoleDefinitionName') })
        $atSub = @($all | Where-Object { & $isAncestor (Get-SIInstallProp $_ 'Scope') $subId } | ForEach-Object { [string](Get-SIInstallProp $_ 'RoleDefinitionName') })
        $canWrite = @($atRg | Where-Object { $script:SIInstallRoleWrite -contains $_ }).Count -gt 0
        $canRbac  = @($atRg | Where-Object { $script:SIInstallRoleRbac -contains $_ }).Count -gt 0
        $canSub   = @($atSub | Where-Object { $script:SIInstallRoleWrite -contains $_ }).Count -gt 0
        $custom   = @($atRg | Where-Object { $script:SIInstallRoleWrite -notcontains $_ -and $script:SIInstallRoleRbac -notcontains $_ -and $_ -notmatch '(?i)reader' })
        $ctx.Facts['canRegisterProviders'] = $canSub
        $rgExists = $null -ne (Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIAzResourceGroup' -Arguments ([ordered]@{ Name = $rg; ErrorAction = 'SilentlyContinue' }))
        $ctx.Facts['resourceGroupExisted'] = $rgExists
        # #564: what an Owner does by hand is an Azure portal path -- a customer has no az CLI (Get-SIInstallPortalText)
        if (-not $rgExists -and -not $canSub) {
            throw (New-SIInstallFailure -Message ('Resource group {0} does not exist, and your account cannot create it.' -f $rg) -ActionText (Get-SIInstallPortalText -Kind 'CreateResourceGroup' -Ctx $ctx) -Command $ctx.ResumeCommand)
        }
        if ((-not $canWrite -or -not $canRbac) -and -not $custom.Count) {
            $miss = @(); if (-not $canWrite) { $miss += 'Contributor' }; if (-not $canRbac) { $miss += 'Role Based Access Control Administrator' }
            $txt = if ($rgExists) { Get-SIInstallPortalText -Kind 'GrantRgAccess' -Ctx $ctx -Roles $miss } else { Get-SIInstallPortalText -Kind 'CreateResourceGroup' -Ctx $ctx }
            throw (New-SIInstallFailure -Message ('Your account needs {0} on resource group {1}.' -f ($miss -join ' and '), $rg) -ActionText $txt -Command $ctx.ResumeCommand)
        }
        # What the install will hand to someone else (it does not stop for these).
        $handoff = @()
        $outsideScopes = @(Get-SIInstallReaderScopes -Values $v); if ($v['securityWorkspaceId']) { $outsideScopes += [string]$v['securityWorkspaceId'] }
        $canOutside = $true
        foreach ($sc in $outsideScopes) {
            # GRANT-READ-1: the subscription's role assignments could not be read -- what the person may do outside is not
            # known, so those grants are handed on (never a stop)
            if (-not $subRead.Ok) { $canOutside = $false; continue }
            $sr = & $readAssigned $subId
            $roles = @(@($sr.Items) | Where-Object { & $isAncestor (Get-SIInstallProp $_ 'Scope') $sc } | ForEach-Object { [string](Get-SIInstallProp $_ 'RoleDefinitionName') })
            if (-not $sr.Ok) { $canOutside = $false }
            if (-not @($roles | Where-Object { $script:SIInstallRoleRbac -contains $_ }).Count) { $canOutside = $false }
        }
        if (-not $canOutside) { $handoff += 'read access outside the resource group (an Owner or User Access Administrator there)' }
        $isAdmin = $false; $dirRoles = $null   # $null = the directory roles could not be read
        $isApp = Test-SIInstallSignedInAsApp -Ctx $ctx
        try {
            # A person: their directory roles. An app (#413, e.g. the Invardia Support app -- live 2026-10-06, Community
            # rehearsal: /me does not exist for an app, so the check always said "hand it to someone"): ITS directory roles.
            $drUri = if ($isApp) { 'https://graph.microsoft.com/v1.0/servicePrincipals/{0}/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId' -f $oid } else { 'https://graph.microsoft.com/v1.0/me/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId' }
            $dr = Invoke-SIInstallGraph -Ctx $ctx -Uri $drUri
            $dirRoles = @(@(Get-SIInstallProp $dr 'value') | Where-Object { $_ } | ForEach-Object { [string](Get-SIInstallProp $_ 'roleTemplateId') })
            $isAdmin = @($dirRoles | Where-Object { $script:SIInstallDirectoryAdminRoles.ContainsKey($_) }).Count -gt 0
        } catch { }
        if (-not $isAdmin -and $isApp) {
            # ...or the Microsoft Graph application permission that grants app roles (AppRoleAssignment.ReadWrite.All,
            # or RoleManagement.ReadWrite.Directory) -- what Grant-SIIdentity needs to give SecurityInsight's identity
            # its read-only Graph and Defender permissions.
            try {
                $ar = Invoke-SIInstallGraph -Ctx $ctx -Uri ('https://graph.microsoft.com/v1.0/servicePrincipals/{0}/appRoleAssignments?$select=appRoleId,resourceId' -f $oid)
                $isAdmin = @(@(Get-SIInstallProp $ar 'value') | Where-Object { $script:SIInstallGraphGrantAppRoles -contains [string](Get-SIInstallProp $_ 'appRoleId') }).Count -gt 0
            } catch { }
        }
        if (-not $isAdmin) { $handoff += 'read-only Microsoft Graph and Defender permissions (a Privileged Role Administrator)' }
        # what a person without a directory role cannot do either -- said NOW, not first at the step an hour later. Only when the
        # roles were READ and lack it; an install signed in as an app is told by its sign-in check
        if (-not $isApp -and $null -ne $dirRoles -and -not $isAdmin) { $handoff += @(Get-SIInstallDirectoryHandoff -Ctx $ctx -DirectoryRoles $dirRoles) }
        $ctx.Facts['canGrantOutside'] = $canOutside; $ctx.Facts['isDirectoryAdmin'] = $isAdmin
        # #876: an install that runs as an APPLICATION has no person to make the web app's first administrator: the people
        # named for it must exist in the directory -- checked NOW, before anything is created (it used to stop at the web
        # app step, an hour into the install)
        $null = Assert-SIInstallWebAppAdmins -Ctx $ctx
        # #876: the shared mailbox needs Exchange Online -- read from the tenant's subscriptions now, so a tenant without it
        # is told plainly (information) instead of a mail step that warns at the end
        $exoNote = ''
        if ([string]$v['mailMode'] -eq 'sharedMailbox') {
            $exo = Get-SIInstallExchangeOnline -Ctx $ctx
            $ctx.Facts['exchangeOnline'] = $exo
            if ($exo -eq $false) { $exoNote = ' ' + (Get-SIInstallNoExchangeText) }
        }
        $msg = 'You can install SecurityInsight in {0}.' -f $rg
        if ($custom.Count -and (-not $canWrite -or -not $canRbac)) { $msg += ' Your access there comes from a custom role, so it could not be confirmed in advance.' }
        $msg += $exoNote
        if ($handoff.Count) {
            return (New-SIInstallResult -State 'warning' -Message ($msg + ' The install will hand these to someone else, with the exact command: ' + ($handoff -join '; ') + '.') `
                -Action ([ordered]@{ text = 'Nothing to do now: the install continues without them and lists the steps, with the commands, at the end.'; command = $null }))
        }
        New-SIInstallResult -Message $msg
    }

    $t['preflight-providers'] = {
        param($ctx)
        # #564: every resource provider the install WRITES to (one list, Get-SISetupResourceProviderList)
        # Azure SQL in every install with the database (both versions, owner 2026-10-18)
        $private = [bool]$ctx.Values['privateNetwork']
        $need = @(Get-SISetupResourceProviderList -Pro:([bool]$ctx.Data -or [bool]$ctx.Pro -or $ctx.Edition -eq 'pro') -Private:$private)
        # INSTALL-PROVIDERS-1: a private install also writes where its network, its central DNS zones and its hub are
        $elsewhere = @()
        if ($private) {
            $hostSub = [string]$ctx.Values['subscriptionId']
            $target = Get-SIInstallPrivateNetworkTarget -Values $ctx.Values -ResourceGroupId ('/subscriptions/{0}/resourceGroups/{1}' -f $hostSub, $ctx.Names.ResourceGroup)
            $elsewhere = @(Get-SIPrivateNetworkSubscriptions -Target $target -SubscriptionId $hostSub | ForEach-Object { 'Microsoft.Network@' + $_ })
        }
        $missing = @(); $registering = @(); $unread = @(); $off = @()
        foreach ($item in @($need) + $elsewhere) {
            $st = Get-SIInstallProviderState -Ctx $ctx -Item $item
            if ($st -eq 'Registered') { continue }
            if ($st -eq 'NotRegistered') { $off += $item }      # Azure said so: nothing of this service can be here yet
            if ($st -eq 'Registering') { $registering += $item }
            elseif (-not $st -and $elsewhere -contains $item) { $unread += $item }   # no right to read there: said, its create names it if it matters
            else { $missing += $item }
        }
        # Azure has these accepted already: waited for, never registered again
        $ctx.Facts['providersRegistering'] = $registering
        $ctx.Facts['providersToRegister'] = @($missing) + @($registering)
        $ctx.Facts['providersReadOff'] = @($off)
        $note = if ($unread.Count) { ' Could not be read: {0}.' -f (Format-SIInstallProviders $unread) } else { '' }
        if (-not $missing.Count) {
            if ($registering.Count) { return (New-SIInstallResult -Message ('Azure is registering {0}; the install waits for it.{1}' -f (Format-SIInstallProviders $registering), $note)) }
            return (New-SIInstallResult -Message ('Every resource provider SecurityInsight needs is registered.{0}' -f $note))
        }
        # what the account may do in ANOTHER subscription is only known when it registers there: before anything is created
        $here = @($missing | Where-Object { $_ -notmatch '@' })
        if ([bool]$ctx.Facts['canRegisterProviders'] -or -not $here.Count) { return (New-SIInstallResult -Message ('Not registered yet, the install registers them: {0}.{1}' -f (Format-SIInstallProviders $missing), $note)) }
        throw (New-SIInstallFailure -Message ('These resource providers are not registered, and your account cannot register them: {0}.' -f (Format-SIInstallProviders $here)) `
            -ActionText (Get-SIInstallPortalText -Kind 'RegisterProviders' -Ctx $ctx -Names $here) -Command $ctx.ResumeCommand)
    }

    $t['preflight-names'] = {
        param($ctx)
        $v = $ctx.Values; $sub = [string]$v['subscriptionId']
        # framework section 5.5: an existing install under the EARLIER default group is never missed by the new default rg-si
        $earlierRg = Resolve-SIInstallEarlierDefaultGroup -Ctx $ctx
        if ($earlierRg) { $v = $ctx.Values }
        # framework section 5.5 + PRO-COMMUNITY-SAME: one install per resource group; the edition never stops it (said, one line)
        $null = Assert-SIInstallGroupEdition -Ctx $ctx
        # An existing install keeps its storage / Key Vault / registry / SQL server names; a new one gets the suffixed names.
        $keptNames = @(Resolve-SIInstallExistingNames -Ctx $ctx)
        if ($earlierRg) { $keptNames = @($earlierRg) + $keptNames }
        # an install that runs a NEWER version is never taken back by a signed release that does not say so itself
        Assert-SIInstallNotOlder -Ctx $ctx
        $n = $ctx.Names
        $problems = @(); $cmds = @()
        # A name check is answered by its resource provider: before that provider is registered on the subscription, ARM
        # answers checkNameAvailability with "SubscriptionNotFound" (live 2026-10-06, the Community rehearsal in a fresh
        # tenant). The install registers the provider itself (preflight-providers), so such a name is checked when it is
        # created instead -- never a failed preflight.
        $unreg = @($ctx.Facts['providersToRegister'] | Where-Object { $_ })
        $later = @()
        if ($unreg -contains 'Microsoft.Storage') { $later += $n.StorageAccount }
        if ($unreg -contains 'Microsoft.KeyVault') { $later += $n.KeyVault }
        if ($unreg -contains 'Microsoft.ContainerRegistry') { $later += $n.Acr }
        if (($ctx.Data -or $ctx.Pro) -and $unreg -contains 'Microsoft.Sql') { $later += $n.SqlServer }
        # framework 12.11d item 3: the names checked later are checked again by the resource-group step once their provider is
        # registered there (a taken name is said in plain words, never a raw 409 when it is created)
        $ctx.Facts['namesCheckedLater'] = @($later)
        # storage account, Key Vault, container registry
        $g = Get-SIInstallGlobalNameProblems -Ctx $ctx -Skip $later
        $problems += @($g.Problems); $cmds += @($g.DeletedKeyVaults); $keptNames += @($g.Kept)
        # the existing workspace (v1: in SecurityInsight's resource group)
        if ([string]$v['workspaceMode'] -eq 'existing') {
            $ws = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIAzOperationalInsightsWorkspace' -Arguments ([ordered]@{ ResourceGroupName = $n.WorkspaceResourceGroup; Name = $n.Workspace; ErrorAction = 'SilentlyContinue' })
            if (-not $ws) { $problems += ('the workspace {0} was not found, or your account cannot read it' -f $v['workspaceId']) }
            elseif ($n.WorkspaceResourceGroup -ne $n.ResourceGroup) {
                $problems += ('an existing workspace must be in SecurityInsight''s resource group (it is in {0}): choose "Create a dedicated workspace", or set the resource group to {0}' -f $n.WorkspaceResourceGroup)
            }
        }
        if (($ctx.Data -or $ctx.Pro) -and $ctx.ProSteps.Contains('preflight-names-pro')) { $pp = & $ctx.ProSteps['preflight-names-pro'] $ctx; $problems += @($pp) }
        if ($problems.Count) {
            # framework 12.11d: the way out is right for how the names are made (the resource group, or Invardia's install id)
            throw (New-SIInstallFailure -Message ('Names: {0}.' -f ($problems -join '; ')) `
                -ActionText (Get-SIInstallNameWayOutText -Ctx $ctx -DeletedKeyVault $(if ($cmds.Count) { [string]$cmds[0] } else { '' }) -ProtectedKeyVault $(if (@($g.ProtectedKeyVaults).Count) { [string]@($g.ProtectedKeyVaults)[0] } else { '' }) -ProtectedUntil ([string]$g.ProtectedUntil)) `
                -Command $ctx.ResumeCommand)
        }
        Save-SIInstallNames -Ctx $ctx
        $all = @($n.ResourceGroup, $n.StorageAccount, $n.KeyVault, $n.Acr) + @(if ($ctx.Data -or $ctx.Pro) { $n.SqlServer })
        $keptNote = if ($keptNames.Count) { (' Kept the names of the existing install: {0}.' -f ($keptNames -join ', ')) } else { '' }
        if ($later.Count) {
            $checked = @($all | Where-Object { $later -notcontains $_ })
            return (New-SIInstallResult -Message ('Names are free or already this install''s: {0}. Checked when they are created, after the install registers their resource provider: {1}.{2}' -f ($checked -join ', '), ($later -join ', '), $keptNote))
        }
        New-SIInstallResult -Message ('Names are free or already this install''s: {0}.{1}' -f ($all -join ', '), $keptNote)
    }

    # #876: the region is asked of Azure BEFORE anything is created (a workspace refused in the default region was found
    # only when it was created, 2026-10-12): every resource type SecurityInsight creates, from the providers' own location
    # lists, the storage SKUs' restrictions for this subscription and the regions the subscription may use. A refusal
    # stops here with one line -- which resource, which region, which regions would work. What Azure's metadata cannot
    # tell (a type it lists no regions for) is checked when that resource is created; that is said, never a stop.
    $t['preflight-region'] = {
        param($ctx)
        $sub = [string]$ctx.Values['subscriptionId']
        $needs = @(Get-SIInstallRegionNeeds -Ctx $ctx)
        $prov = @{}
        foreach ($ns in @($needs | ForEach-Object { $_.Namespace } | Select-Object -Unique)) {
            $d = Invoke-SIInstallArmGetJson -Ctx $ctx -Path ('/subscriptions/{0}/providers/{1}?api-version=2021-04-01' -f $sub, $ns)
            if ($d) { $prov[$ns] = $d }
        }
        $skus = @(); $sk = Invoke-SIInstallArmGetJson -Ctx $ctx -Path ('/subscriptions/{0}/providers/Microsoft.Storage/skus?api-version=2023-01-01' -f $sub); if ($sk) { $skus = @(Get-SIInstallProp $sk 'value') }
        $regs = @(); $rl = Invoke-SIInstallArmGetJson -Ctx $ctx -Path ('/subscriptions/{0}/locations?api-version=2022-12-01' -f $sub); if ($rl) { $regs = @(Get-SIInstallProp $rl 'value') }
        $r = Test-SIInstallRegionOffer -Needs $needs -Providers $prov -StorageSkus $skus -SubscriptionRegions $regs
        if ($r.Refused.Count) {
            $what = @($r.Refused | ForEach-Object { '{0} in {1}' -f $_.Label, $_.Location })
            $alt = if ($r.Alternatives.Count) { ' Regions that accept every SecurityInsight resource for this subscription: {0}.' -f ($r.Alternatives -join ', ') } else { '' }
            # the ready line names only a region Azure's deployment check does not refuse either (it creates nothing)
            $no = @($r.Refused | ForEach-Object { $_.Location } | Select-Object -Unique); $to = ''
            foreach ($cand in @($r.Alternatives)) {
                $moved = @($needs | Where-Object { $no -contains $_.Location } | ForEach-Object { $o = $_.PSObject.Copy(); $o.Location = $cand; $o })
                if ((Invoke-SIInstallRegionValidate -Ctx $ctx -Needs $moved -Region $cand -ResourceGroupExists $false).State -eq 'ok') { $to = $cand; break }
            }
            $act = Get-SIInstallChangeAnswer -Ctx $ctx -PageField 'Azure region' -Set (Get-SIInstallRegionAnswer -Ctx $ctx -Region $no -To $to)
            throw (New-SIInstallFailure -Message ('Azure does not accept {0} for this subscription.{1} Nothing was changed.' -f ($what -join '; '), $alt) @act)
        }
        # installer rule 9: the region's offer above is not enough -- Azure can still refuse NEW resources there for THIS
        # subscription ("the region is not accepting new customers", RequestDisallowedByAzure). An ARM deployment VALIDATE of
        # one resource per service asks it before anything exists (it creates nothing); a refusal stops here with the
        # nearby regions that validate. Any other answer of the check is a note: the create-time catch stays.
        $nw = Test-SIInstallRegionAcceptsNew -Ctx $ctx -Needs $needs -SubscriptionRegions $regs
        if ($nw.Refused) {
            $nice = @($regs | Where-Object { (ConvertTo-SIInstallRegionKey ([string](Get-SIInstallProp $_ 'name'))) -eq $nw.Refused.Region } | ForEach-Object { [string](Get-SIInstallProp $_ 'displayName') } | Where-Object { $_ }) | Select-Object -First 1
            $act = Get-SIInstallChangeAnswer -Ctx $ctx -PageField 'Azure region' -Set (Get-SIInstallRegionAnswer -Ctx $ctx -Region $nw.Refused.Region -To ([string](@($nw.Refused.Alternatives) | Select-Object -First 1)))
            throw (New-SIInstallFailure -Message (Get-SIInstallRegionRefusedText -Region $(if ($nice) { $nice } else { $nw.Refused.Region }) -Alternatives @($nw.Refused.Alternatives)) @act)
        }
        $note = ''
        if (@($nw.Accepted).Count) { $note += (' Azure''s deployment check accepts new resources in {0} for this subscription.' -f (@($nw.Accepted) -join ' and ')) }
        if (@($nw.Notes).Count) { $note += (' ' + ((@($nw.Notes) | ForEach-Object { $_ + '.' }) -join ' ')) }
        $regions = @($needs | ForEach-Object { $_.Location } | Select-Object -Unique)
        if ($r.Unknown.Count) {
            return (New-SIInstallResult -Message ('{0} accepts what Azure lists for this subscription; checked when created: {1}.{2}' -f ($regions -join ' and '), ($r.Unknown -join ', '), $note))
        }
        New-SIInstallResult -Message ('{0} accepts every resource SecurityInsight creates.{1}' -f ($regions -join ' and '), $note)
    }

    # #876: the subscription's quota in the region, before anything is created: one Container Apps environment more (when the
    # install has none yet) and, when it has one, enough cores in it for what SecurityInsight's own sizing sets.
    $t['preflight-quota'] = {
        param($ctx)
        $v = $ctx.Values; $n = $ctx.Names; $sub = [string]$v['subscriptionId']
        $loc = ConvertTo-SIInstallRegionKey ([string]$v['location'])
        $need = $null
        try { $need = Get-SIInstallQuotaNeed -SIRoot $ctx.SIRoot -Jobs (@($ctx.Engines).Count + 1) -WebApp:([bool](($ctx.Data -or $ctx.Pro) -and [bool]$v['webApp'])) } catch { $need = $null }
        $envPath = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/managedEnvironments/{2}' -f $sub, $n.ResourceGroup, $n.ContainerEnv
        $env = Invoke-SIInstallArmGetJson -Ctx $ctx -Path ($envPath + '?api-version=2024-03-01')
        $hasEnv = [bool]($env -and [string](Get-SIInstallProp $env 'id'))
        $lines = @()
        if (-not $hasEnv) {
            $u = Invoke-SIInstallArmGetJson -Ctx $ctx -Path ('/subscriptions/{0}/providers/Microsoft.App/locations/{1}/usages?api-version=2024-03-01' -f $sub, $loc)
            $row = @(@(Get-SIInstallProp $u 'value') | Where-Object { [string](Get-SIInstallProp (Get-SIInstallProp $_ 'name') 'value') -eq 'ManagedEnvironmentCount' }) | Select-Object -First 1
            if (-not $row) { $lines += 'Container Apps environments: the quota could not be read -- checked when the environment is created' }
            else {
                $cur = [double](Get-SIInstallProp $row 'currentValue'); $lim = [double](Get-SIInstallProp $row 'limit')
                if ($lim -le 0 -and $cur -le 0) {
                    # 2026-11-03 (a new subscription): before Microsoft.App is registered -- the install registers it -- Azure
                    # answers 0 of 0; that is not a quota, it is "not known yet". Checked again when the environment is created.
                    $lines += 'Container Apps environments: Azure shows no quota yet (Microsoft.App is registered by the install) -- checked when the environment is created'
                }
                elseif ($cur + 1 -gt $lim) {
                    throw (New-SIInstallFailure -Message ('The subscription has no room for another Container Apps environment in {0}: it uses {1} of its {2}, and SecurityInsight needs one more. Nothing was changed.' -f $loc, $cur, $lim) `
                        -ActionText ('Ask for a higher quota (Azure portal: Quotas > Container Apps > {0} > Managed environment count) and run the install command again, or choose another region ({1}):' -f $loc, 'add -Location ''<another region>'' to it') -Command $ctx.ResumeCommand)
                }
                $lines += ('Container Apps environments: {0} of {1} in use, one more fits' -f $cur, $lim)
            }
        }
        if ($need) {
            if ($hasEnv) {
                $u = Invoke-SIInstallArmGetJson -Ctx $ctx -Path ($envPath + '/usages?api-version=2024-03-01')
                $row = @(@(Get-SIInstallProp $u 'value') | Where-Object { [string](Get-SIInstallProp (Get-SIInstallProp $_ 'name') 'value') -match '(?i)ConsumptionCores|^Cores$' }) | Select-Object -First 1
                if ($row) {
                    $lim = [double](Get-SIInstallProp $row 'limit')
                    if ($lim -lt $need.Cores) {
                        throw (New-SIInstallFailure -Message ('The Container Apps environment {0} may use {1} cores, and SecurityInsight can use {2} at once ({3} jobs at {4} CPU each{5}). Nothing was changed.' -f $n.ContainerEnv, $lim, $need.Cores, $need.Jobs, $need.JobCpu, $(if ($need.WebAppCpu) { (', and the web app at {0}' -f $need.WebAppCpu) } else { '' })) `
                            -ActionText ('Ask for a higher quota (Azure portal: Quotas > Container Apps > {0} > Managed Environment Consumption Cores) of at least {1}, then run the install command again:' -f $loc, $need.Cores) -Command $ctx.ResumeCommand)
                    }
                    $lines += ('the environment''s cores: {0} allowed, SecurityInsight can use {1} at once' -f $lim, $need.Cores)
                } else { $lines += 'the environment''s cores: the quota could not be read -- checked when the jobs run' }
            } else {
                $lines += ('cores: SecurityInsight can use {0} at once; a new environment''s own quota is read once it is created' -f $need.Cores)
            }
        }
        New-SIInstallResult -Message (($lines -join '; ') + '.')
    }

    # INS-06 / INS-08 (framework installer rule 8; a customer's private install 2026-11-03 stopped AFTER the workspace, the
    # data collection endpoint and the storage account were made, because two privatelink zones were missing in the
    # customer's central DNS resource group): EVERY prerequisite of the private network -- the private DNS zones of every
    # private endpoint the install makes, the subnets, the rights on the customer's network and zones, the build subnet's
    # outbound path, the hub and the DNS path -- read here, BEFORE the first resource, and everything missing listed AT ONCE
    # with what to create. A part that could not be read is "not checked" (a warning), never a stop; the hub peering and the
    # DNS path only warn (the install itself only warns on them). Only for a private install (the option's step); in a
    # check-only run (-PreflightOnly / -WhatIf) it is the plan form: it reports and changes nothing.
    $t['preflight-network'] = {
        param($ctx)
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f [string]$ctx.Values['subscriptionId'], $ctx.Names.ResourceGroup
        $target = Get-SIInstallPrivateNetworkTarget -Values $ctx.Values -ResourceGroupId $rgId
        $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Invoke-SIPrivateNetworkPreflight' -Arguments ([ordered]@{ Target = $target; Sql = [bool]($ctx.Data -or $ctx.Pro); Registry = $true })
        if (-not $r.Ok -or $null -eq $r.Value -or $null -eq (Get-SIInstallProp $r.Value 'Ok')) {
            $why = if ($r.Error) { $r.Error } else { 'no answer' }
            return (New-SIInstallResult -State 'warning' -Message ('Private network: the prerequisites could not be checked in advance ({0}) -- not checked; the install checks each part again when it makes it.' -f $why))
        }
        $p = $r.Value
        $lines = @($p.Lines)
        foreach ($l in $lines) { Write-SIInstallConsole -Ctx $ctx -Text ('  ' + $l) -Color $(if ($l -like 'MISSING*') { 'Yellow' } elseif ($l -like 'NOT CHECKED*' -or $l -like 'note*') { 'DarkYellow' } else { 'Gray' }) }
        # PRIVATE-NO-TLS-INSPECT-1: BEFORE anything is created, per subnet the hosts to allow outbound and NOT to TLS-inspect
        $egressLines = @(Get-SIInstallProp $p 'EgressLines')
        foreach ($l in $egressLines) { if ($l) { Write-SIInstallConsole -Ctx $ctx -Text ('  ' + $l) -Color 'Cyan' } }
        $nc = @(@($p.NotChecked) | ForEach-Object { [string]$_.Line })
        $notes = @(@($p.Notes) | ForEach-Object { [string]$_.Line })
        if (-not [bool]$p.Ok) {
            $list = @(Format-SIPrivateNetworkPreflightMissing -Missing @($p.Missing))
            throw (New-SIInstallFailure -Message ('Private network: {0} prerequisite(s) missing. Nothing was created. {1}' -f $list.Count, ($list -join ' ')) `
                -ActionText 'Your network team (or you) creates or grants every item in the list -- all of them, the install found them in one go -- then run the install command again:' -Command $ctx.ResumeCommand `
                -Detail ([ordered]@{ missing = $list; notChecked = $nc; notes = $notes; lines = $lines; egress = $egressLines }))
        }
        $zones = @($p.Zones)
        $msg = 'Private network: every prerequisite that could be read is in place -- the network, the subnets, the build subnet''s outbound path and the private DNS zones ({0}).' -f ($zones -join ', ')
        if ($nc.Count) { $msg += (' Not checked (could not be read; the install checks again when it makes them): {0}.' -f ($nc -join '; ')) }
        if ($notes.Count) { $msg += (' Notes: {0}.' -f ($notes -join '; ')) }
        New-SIInstallResult -State $(if ($nc.Count -or $notes.Count) { 'warning' } else { 'ok' }) -Message $msg -Detail ([ordered]@{ lines = $lines; egress = $egressLines })
    }

    $t['resource-group'] = {
        param($ctx)
        $v = $ctx.Values; $n = $ctx.Names
        $reg = @($ctx.Facts['providersToRegister'] | Where-Object { $_ })
        $accepted = @($ctx.Facts['providersRegistering'] | Where-Object { $_ })
        # another subscription first: an account that may not register there is stopped before anything is changed
        foreach ($item in @($reg | Where-Object { $accepted -notcontains $_ } | Sort-Object { $_ -notmatch '@' })) {
            $a = Get-SIInstallProviderArguments -Item $item; $a['ErrorAction'] = 'Stop'
            try { $null = Invoke-SIInstallAz -Ctx $ctx -Command 'Register-SIResourceProvider' -Arguments $a }
            catch {
                throw (New-SIInstallFailure -Message ('The resource provider {0} is not registered, and your account could not register it ({1}). No Azure resource was created.' -f (Format-SIInstallProviders @($item)), (Get-SIInstallRefusalWords -ErrorText ([string]$_.Exception.Message))) `
                    -ActionText (Get-SIInstallPortalText -Kind 'RegisterProviders' -Ctx $ctx -Names @($item)) -Command $ctx.ResumeCommand)
            }
        }
        # INSTALL-PROVIDERS-1 v2: a provider Azure ACCEPTED and still reports as Registering after 2 minutes no longer holds the
        # install (said, a warning): a create that comes too early waits for it by itself (Invoke-SIAzRestRequest). Any other state
        # stops here, before the first resource.
        $open = @(Wait-SIInstallProviderRegistration -Ctx $ctx -ProviderNamespace $reg)
        $stuck = @($open | Where-Object { $_.State -and $_.State -ne 'Registering' } | ForEach-Object Item)
        if ($stuck.Count) {
            throw (New-SIInstallFailure -Message ('These resource providers are still not registered: {0}. No Azure resource was created.' -f (Format-SIInstallProviders $stuck)) `
                -ActionText (Get-SIInstallPortalText -Kind 'RegisterProviders' -Ctx $ctx -Names $stuck) -Command $ctx.ResumeCommand)
        }
        $pending = @($open | ForEach-Object Item)
        # framework 12.11d item 3: preflight could not check these names (their provider was not registered yet) -- now that it
        # is, they are checked BEFORE anything is created: a taken name stops here in plain words with the way out. A provider
        # still registering: its create is caught instead (Get-SIInstallNameConflictFailure), never a raw 409.
        $laterNames = @($ctx.Facts['namesCheckedLater'] | Where-Object { $_ })
        if ($laterNames.Count) {
            $nsOf = @{ StorageAccount = 'Microsoft.Storage'; KeyVault = 'Microsoft.KeyVault'; Acr = 'Microsoft.ContainerRegistry'; SqlServer = 'Microsoft.Sql' }
            $nowOk = @(); $stillLater = @()
            foreach ($k in $nsOf.Keys) {
                $nm = [string]$n[$k]
                if (-not $nm -or $laterNames -notcontains $nm) { continue }
                if ($pending -contains $nsOf[$k]) { $stillLater += $nm } else { $nowOk += $k }
            }
            $problems = @(); $dels = @(); $prot = ''; $protUntil = ''
            if (@($nowOk | Where-Object { $_ -ne 'SqlServer' }).Count) {
                $skip = @(foreach ($k in 'StorageAccount', 'KeyVault', 'Acr') { if ($nowOk -notcontains $k) { [string]$n[$k] } })
                $g = Get-SIInstallGlobalNameProblems -Ctx $ctx -Skip $skip
                $problems += @($g.Problems); $dels += @($g.DeletedKeyVaults)
                if (@($g.ProtectedKeyVaults).Count) { $prot = [string]@($g.ProtectedKeyVaults)[0]; $protUntil = [string]$g.ProtectedUntil }
            }
            if ($nowOk -contains 'SqlServer' -and ($ctx.Data -or $ctx.Pro) -and $ctx.ProSteps.Contains('preflight-names-pro')) {
                $ctx.Facts['providersRegisteredNow'] = @(@($ctx.Facts['providersRegisteredNow'] | Where-Object { $_ }) + 'Microsoft.Sql')
                $problems += @(& $ctx.ProSteps['preflight-names-pro'] $ctx)
            }
            $ctx.Facts['namesCheckedLater'] = @($stillLater)
            if ($problems.Count) {
                # review round 2 (item 6): precise -- the resource providers may have been registered above, nothing else was made
                throw (New-SIInstallFailure -Message ('Names: {0}. No Azure resource was created{1}.' -f ($problems -join '; '), $(if ($reg.Count) { ' (only the resource providers this install needs were registered on the subscription)' } else { '' })) `
                    -ActionText (Get-SIInstallNameWayOutText -Ctx $ctx -DeletedKeyVault $(if ($dels.Count) { [string]$dels[0] } else { '' }) -ProtectedKeyVault $prot -ProtectedUntil $protUntil) `
                    -Command $ctx.ResumeCommand)
            }
        }
        $done = @($reg | Where-Object { $pending -notcontains $_ })
        $note = if ($done.Count) { (' Registered: {0}.' -f (Format-SIInstallProviders $done)) } else { '' }
        if ($pending.Count) { $note += (' Still registering (Azure finishes it in the background; the install goes on): {0}.' -f (Format-SIInstallProviders $pending)) }
        $state = if ($pending.Count) { 'warning' } else { 'ok' }
        $existing = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIAzResourceGroup' -Arguments ([ordered]@{ Name = $n.ResourceGroup; ErrorAction = 'SilentlyContinue' })
        if ($existing) { return (New-SIInstallResult -State $state -Message ('Using the existing resource group {0}.{1}' -f $n.ResourceGroup, $note)) }
        $tenantTag = [string]$v['tenantId']
        try { $tn = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SITenant' -Arguments ([ordered]@{ TenantId = [string]$v['tenantId']; ErrorAction = 'Stop' }); if ("$(Get-SIInstallProp $tn 'DefaultDomain')".Trim()) { $tenantTag = [string](Get-SIInstallProp $tn 'DefaultDomain') } } catch { }
        # framework NAM-01 (Invardia's check 2026-11-20: a new install's resource group had an empty "owner" tag): the owner the
        # customer gives, else the PERSON who signed in for the install (never an app's id, never a name baked into code)
        $ownerTag = Get-SIInstallOwnerTag -Given ([string]$v['owner']) -Account ([string]$ctx.Facts['account']) -AccountType ([string]$ctx.Facts['accountType'])
        $tags = Get-SIResourceGroupTags -Ring 'prod' -Edition $ctx.Edition -Hosting 'ca' -Tenant $tenantTag -Owner $ownerTag
        try {
            $null = Invoke-SIInstallAz -Ctx $ctx -Command 'New-SIAzResourceGroup' -Arguments ([ordered]@{ Name = $n.ResourceGroup; Location = [string]$v['location']; Tag = (ConvertTo-SIAzTagHashtable -Tags $tags); ErrorAction = 'Stop' })
        } catch {
            throw (New-SIInstallFailure -Message ('Resource group {0} could not be created: {1}' -f $n.ResourceGroup, $_.Exception.Message) `
                -ActionText (Get-SIInstallPortalText -Kind 'CreateResourceGroup' -Ctx $ctx) -Command $ctx.ResumeCommand)
        }
        New-SIInstallResult -State $state -Message ('Created {0} in {1}, tagged product, ring, edition, hosting, tenant, owner and purpose.{2}' -f $n.ResourceGroup, $v['location'], $note)
    }

    $t['workspace'] = {
        param($ctx)
        $i = Get-SIInstallInfra -Ctx $ctx
        $ctx.Facts['workspaceResourceId'] = [string]$i['WorkspaceResourceId']
        New-SIInstallResult -Message ('Log Analytics workspace {0}.' -f $i['WorkspaceName']) -Detail ([ordered]@{ workspaceResourceId = $i['WorkspaceResourceId'] })
    }
    $t['data-collection-endpoint'] = {
        param($ctx)
        $i = Get-SIInstallInfra -Ctx $ctx
        New-SIInstallResult -Message ('Data collection endpoint {0}; the data collection rules are made on the first run.' -f $i['DceName'])
    }
    $t['storage'] = {
        param($ctx)
        $i = Get-SIInstallInfra -Ctx $ctx
        New-SIInstallResult -Message ('Storage account {0} (sign-in only, no access key).' -f $i['StorageAccountName'])
    }

    $t['key-vault'] = {
        param($ctx)
        $v = $ctx.Values; $n = $ctx.Names
        $null = Get-SIInstallInfra -Ctx $ctx
        $kv = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIKeyVault' -Arguments ([ordered]@{ VaultName = $n.KeyVault; ErrorAction = 'Stop' })
        $kvId = [string](Get-SIInstallProp $kv 'ResourceId')
        if (-not $kvId) { throw (New-SIInstallFailure -Message ('Key Vault {0} was not found after it was created.' -f $n.KeyVault)) }
        $ctx.Facts['keyVaultId'] = $kvId
        # You (the installer) may write secrets to the install's own vault: the licence and the keys you are asked for.
        Set-SIInstallKvAccess -Ctx $ctx
        Update-SIInstallConfigFile -Ctx $ctx
        # The keys -- never wizard answers: asked for here, only when the feature is on, and written straight to the vault.
        $want = @()
        # The OpenAI key is written as SI-OpenAI-Key (the one name). DATA-SI3-042: OpenAI-ApiKey stays readable for good (Invardia
        # 2026-12-22: no copy, no new write right at customer installs); SI-OpenAI-Key is the only name written -- a vault that
        # already holds the older name counts as "already stored" and is not asked again.
        if ([bool]$v['aiClassification']) { $want += [pscustomobject]@{ Name = 'SI-OpenAI-Key'; Label = 'Azure OpenAI key'; AlsoStoredAs = @('OpenAI-ApiKey') } }   # DATA-SI3-042: read only
        if ([bool]$v['shodan'])           { $want += [pscustomobject]@{ Name = 'SI-Shodan-ApiKey'; Label = 'Shodan API key' } }
        if ([string]$v['mailMode'] -eq 'smtp' -and "$($v['smtpUser'])".Trim()) { $want += [pscustomobject]@{ Name = 'SI-Smtp-Password'; Label = ('SMTP password for {0}' -f $v['smtpUser']) } }
        $stored = @(); $already = @(); $later = @()
        foreach ($w in $want) {
            $s = $null; try { $s = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIAzKeyVaultSecret' -Arguments ([ordered]@{ VaultName = $n.KeyVault; Name = $w.Name; ErrorAction = 'SilentlyContinue' }) } catch { }
            # DATA-SI3-042: the older name of the same key (read only, never written)
            foreach ($alt in @(if ($w.PSObject.Properties['AlsoStoredAs']) { $w.AlsoStoredAs })) {
                if ($s) { break }
                try { $s = Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIAzKeyVaultSecret' -Arguments ([ordered]@{ VaultName = $n.KeyVault; Name = [string]$alt; ErrorAction = 'SilentlyContinue' }) } catch { }
            }
            if ($s) { $already += $w.Label; continue }
            if (-not [bool](& $ctx.Seams.IsInteractive)) { $later += $w; continue }
            $sec = & $ctx.Seams.ReadSecret ('{0} (not shown; Enter to skip)' -f $w.Label)
            if (-not $sec -or $sec.Length -eq 0) { $later += $w; continue }
            $ok = $false; $last = ''
            # A new role assignment needs a moment before the vault honours it.
            # only the vault's refusal of the new right is waited for (about 6 minutes); anything else stops at once
            foreach ($try in 1..18) {
                try { $null = Invoke-SIInstallAz -Ctx $ctx -Command 'Set-SIAzKeyVaultSecret' -Arguments ([ordered]@{ VaultName = $n.KeyVault; Name = $w.Name; SecretValue = $sec; ErrorAction = 'Stop' }); $ok = $true; break }
                catch {
                    $last = $_.Exception.Message
                    if (-not (Test-SIAccessNotYetAnswer -Text $last)) { break }
                    if ($try -lt 18) { & $ctx.Seams.Sleep 20 }
                }
            }
            if ($ok) { $stored += $w.Label } else { $later += $w; $ctx.Facts['lastSecretError'] = (Protect-SIInstallText $last) }
        }
        # #240: the Invardia install key from the installation bundle -- straight to the vault, never echoed. (No bundle key:
        # a Pro install claims one with its licence in the licence step; the updater also claims one when none is stored.)
        if ($ctx.InstallKey) {
            if (Save-SIInstallBundleKey -Ctx $ctx) { $stored += 'Invardia install key' }
            else {
                # NEVER a claim instead (#417): the updater-job step tries again and installs no updater until the key is in.
                return (New-SIInstallResult -State 'warning' -Message ('Key Vault {0}. The Invardia install key from your installation page could not be stored yet; the install tries again before it installs the updater, and no other key is claimed.' -f $n.KeyVault) `
                    -Action ([ordered]@{ text = 'If the install stops at "Updates from Invardia", run the install command again once the vault accepts your writes (a new role assignment takes a minute):'; command = $ctx.ResumeCommand }))
            }
        }
        $msg = 'Key Vault {0}.' -f $n.KeyVault
        if ($stored.Count) { $msg += (' Stored: {0}.' -f ($stored -join ', ')) }
        if ($already.Count) { $msg += (' Already in the vault: {0}.' -f ($already -join ', ')) }
        if ($later.Count) {
            # #564: a portal path (a customer has no az CLI), or the install itself in an interactive shell (a masked prompt)
            $where = ($later | ForEach-Object { '{0} (secret name {1})' -f $_.Label, $_.Name }) -join '; '
            return (New-SIInstallResult -State 'warning' -Message ($msg + (' Not stored yet: {0}. The feature waits until it is in the vault.' -f (($later | ForEach-Object { $_.Label }) -join ', '))) `
                -Action ([ordered]@{ text = ('Add it to Key Vault {0} as someone who may write secrets there -- Azure portal: Key vaults > {0} > Objects > Secrets > Generate/Import: {1} -- or run the install command again in an interactive PowerShell: it asks for the value at a masked prompt.' -f $n.KeyVault, $where); command = $ctx.ResumeCommand }))
        }
        New-SIInstallResult -Message $msg
    }

    $t['licence'] = {
        param($ctx)
        if ($ctx.Edition -ne 'pro') { return (New-SIInstallResult -State 'skipped' -Message 'No licence was given: the free version is installed, with its database and web app. A licence added later turns on the paid features of SecurityInsight Pro.') }
        # A Pro install WITHOUT a licence (the launcher stamped pro, 3.0.22: it starts on the public package) waits for its
        # licence like every other step -- the public package carries no Pro steps, and `& $null` stopped a live private
        # install here (2026-11-04)
        if ($ctx.AwaitLicence -or -not ($ctx.ProSteps -and $ctx.ProSteps.Contains('licence'))) { return (New-SIInstallResult -State 'skipped' -Message $script:SIAwaitLicenceText) }
        & $ctx.ProSteps['licence'] $ctx
    }

    $t['container-registry-image'] = {
        param($ctx)
        $null = Invoke-SIInstallBootstrap -Ctx $ctx
        New-SIInstallResult -Message ('Container registry {0}, image si-orchestrator:{1}.' -f $ctx.Names.Acr, $ctx.ImageTag)
    }

    $t['container-environment'] = {
        param($ctx)
        $n = $ctx.Names
        $getEnv = { (Invoke-SIInstallArmTry -Ctx $ctx -Command 'Get-SIManagedEnvironment' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = $n.ContainerEnv })).Value }
        $env = & $getEnv
        if (-not $env -and -not $ctx.Cache.Contains('bootstrapRan')) {
            $null = Invoke-SIInstallBootstrap -Ctx $ctx -SkipImageBuild
            $env = & $getEnv
        }
        if (-not $env) { throw (New-SIInstallFailure -Message ('The Container Apps environment {0} was not found after the container setup.' -f $n.ContainerEnv)) }
        $ctx.Facts['containerEnvironmentId'] = [string](Get-SIInstallProp $env 'id')
        # #681 + framework installer rule 11 (2026-11-04: made, recovered OR FOUND, every resource of a private install ends
        # private): a private install NEVER goes on in an environment that is not internal in its subnet. The container setup
        # replaces an EMPTY one (Initialize-SIManagedEnvironment) and stops with the plan for one that holds jobs or apps;
        # should one still be here, the install stops -- nothing runs in a public environment of a private install.
        if ([bool]$ctx.Values['privateNetwork'] -and -not (Test-SIEnvironmentPrivate -Environment $env -SubnetId ([string]$ctx.Facts['appsSubnetId']))) {
            throw (New-SIInstallFailure -Message ('Private network: the Container Apps environment {0} is not internal in your virtual network ({1}), and Azure cannot convert one. Nothing runs in it.' -f $n.ContainerEnv, $(if (Get-Command -Name Get-SIManagedEnvironmentNetworkText -ErrorAction SilentlyContinue) { Get-SIManagedEnvironmentNetworkText -Environment $env } else { 'not internal in the subnet' })) `
                -ActionText ('Run the install command again: an EMPTY environment is replaced by the internal one. One that holds jobs or apps is never removed by the install -- Invardia support moves them (it shows the plan first): ./setup/Set-SIPrivateNetworking.ps1 -ResourceGroup {0} -VnetId {1}' -f $n.ResourceGroup, [string]$ctx.Values['vnetId']) -Command $ctx.ResumeCommand)
        }
        if ([bool]$ctx.Values['privateNetwork']) {
            $repl = [string]$ctx.Facts['environmentReplaced']
            return (New-SIInstallResult -Message ('Container Apps environment {0} in your virtual network, internal (no public address); its logs go to the SecurityInsight workspace.{1}' -f $n.ContainerEnv, $(if ($repl) { ' ' + ($repl -replace '^\s*ENVIRONMENT REPLACED:\s*', 'Replaced: ') } else { '' })) `
                -Detail $(if ($repl) { [ordered]@{ environmentReplaced = $repl } } else { $null }))
        }
        New-SIInstallResult -Message ('Container Apps environment {0}; its logs go to the SecurityInsight workspace.' -f $n.ContainerEnv)
    }

    $t['runtime-identity'] = {
        param($ctx)
        $n = $ctx.Names
        $get = { Invoke-SIInstallAz -Ctx $ctx -Command 'Get-SIUserAssignedIdentity' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = $n.ManagedIdentity; ErrorAction = 'SilentlyContinue' }) }
        $id = & $get
        if (-not $id -and -not $ctx.Cache.Contains('bootstrapRan')) { $null = Invoke-SIInstallBootstrap -Ctx $ctx -SkipImageBuild; $id = & $get }
        if (-not $id) { throw (New-SIInstallFailure -Message ('The managed identity {0} was not found after the container setup.' -f $n.ManagedIdentity)) }
        $ctx.Facts['identityClientId'] = [string](Get-SIInstallProp $id 'ClientId')
        $ctx.Facts['identityPrincipalId'] = [string](Get-SIInstallProp $id 'PrincipalId')
        $ctx.Facts['identityResourceId'] = [string](Get-SIInstallProp $id 'Id')
        Update-SIInstallConfigFile -Ctx $ctx -BlockOnly
        New-SIInstallResult -Message ('SecurityInsight runs as the managed identity {0} -- no password or certificate anywhere.' -f $n.ManagedIdentity)
    }

    $t['grants-resource-group'] = {
        param($ctx)
        $g = Get-SIInstallGrantReport -Ctx $ctx
        $inside = @($g.Roles | Where-Object { $_.Inside })
        if ($g.InsideMissing.Count) {
            throw (New-SIInstallFailure -Message ('{0} grant(s) inside the resource group could not be made: your account cannot assign roles there.' -f $g.InsideMissing.Count) `
                -ActionText ('Ask an Owner of {0} to make these grants (the Azure portal path is on each line) or to run SecurityInsight''s grant script below in this install''s folder, then run the install command again:' -f $ctx.Names.ResourceGroup) `
                -Command ((@($g.InsideTasks) + @(Get-SIInstallGrantCommand -Ctx $ctx)) -join "`n") `
                -Detail ([ordered]@{ missing = @($g.InsideMissing | ForEach-Object { '{0} on {1}' -f $_.Role, $_.Scope }) }))
        }
        # GRANT-READ-1 (3.0.34): a grant OUTSIDE the resource group that setup may not read is NOT KNOWN -- never a stop
        # (live 2026-11-04: the tenant root management group's role assignments could not be read and the install stopped
        # here). The step says so honestly (warning, each one listed as a customer task) and the install goes on.
        $nk = @($g.OutsideNotKnown)
        if ($nk.Count) {
            $nkScopes = @($nk | ForEach-Object { [string]$_.Scope } | Select-Object -Unique)
            $nkTasks = @($g.OutsideTasks | Where-Object { $t = [string]$_; @($nkScopes | Where-Object { $t -match ('on "{0}"' -f [regex]::Escape($_)) }).Count })
            return (New-SIInstallResult -State 'warning' -Message ('{0} grant(s) inside the resource group are in place. Not known: {1} grant(s) outside the resource group, where your account may not read the role assignments: {2}. The install goes on; they are customer tasks.' -f $inside.Count, $nk.Count, ((@($nk | ForEach-Object { '{0} on {1}' -f $_.Role, $_.Scope })) -join '; ')) `
                -Action ([ordered]@{ text = ('CUSTOMER TASK: an Owner or User Access Administrator of {0} checks these grants there and makes any that are missing (the Azure portal path is on each line), or runs SecurityInsight''s grant script below in this install''s folder:' -f ($nkScopes -join ', ')); command = ((@($nkTasks) + @(Get-SIInstallGrantCommand -Ctx $ctx)) -join "`n") }) `
                -Detail ([ordered]@{ notKnown = @($nk | ForEach-Object { '{0} on {1}' -f $_.Role, $_.Scope }) }))
        }
        New-SIInstallResult -Message ('{0} grant(s) inside the resource group are in place.' -f $inside.Count)
    }

    $t['grants-outside-rg'] = {
        param($ctx)
        $g = Get-SIInstallGrantReport -Ctx $ctx
        if ($g.OutsideMissing.Count) {
            $scopes = @($g.OutsideMissing | ForEach-Object { $_.Scope } | Select-Object -Unique)
            $cmd = (@($g.OutsideTasks) + @(Get-SIInstallGrantCommand -Ctx $ctx)) -join "`n"
            # GRANT-READ-1: grants setup may not even read there are said as NOT KNOWN (they may be in place already)
            $nkNote = if (@($g.OutsideNotKnown).Count) { ' {0} of them are not known: your account may not read the role assignments there, so they may be in place already.' -f @($g.OutsideNotKnown).Count } else { '' }
            return (New-SIInstallResult -State 'warning' -Message (('Waiting for {0} read grant(s) outside the resource group; SecurityInsight cannot read that data until they are made.' -f $g.OutsideMissing.Count) + $nkNote) `
                -Action ([ordered]@{ text = ('Ask an Owner or User Access Administrator of {0} to make these grants (the Azure portal path is on each line) or to run SecurityInsight''s grant script below in this install''s folder:' -f ($scopes -join ', ')); command = $cmd }) `
                -Detail ([ordered]@{ missing = @($g.OutsideMissing | ForEach-Object { '{0} on {1}' -f $_.Role, $_.Scope }) }))
        }
        New-SIInstallResult -Message ('{0} read grant(s) outside the resource group are in place.' -f @($g.Roles | Where-Object { -not $_.Inside }).Count)
    }

    $t['api-permissions'] = {
        param($ctx)
        $g = Get-SIInstallGrantReport -Ctx $ctx
        if ($g.PermissionsMissing.Count) {
            return (New-SIInstallResult -State 'warning' -Message ('Waiting for {0} read-only API permission(s) for SecurityInsight''s identity.' -f $g.PermissionsMissing.Count) `
                -Action ([ordered]@{ text = ('Ask a Privileged Role Administrator (or Global Administrator) to grant them -- in Azure Cloud Shell, in this install''s folder, run:'); command = (Get-SIInstallGrantCommand -Ctx $ctx) }) `
                -Detail ([ordered]@{ missing = @($g.PermissionsMissing | ForEach-Object { '{0} ({1})' -f $_.Permission, $_.Resource }); tasks = $g.PermissionTasks }))
        }
        $absent = @($g.Permissions | Where-Object { $_.State -eq 'ABSENT' })
        $msg = '{0} read-only API permission(s) are in place.' -f @($g.Permissions | Where-Object { $_.State -ne 'ABSENT' }).Count
        if ($absent.Count) {
            # e.g. no Defender for Endpoint in the tenant: nothing to grant there, and SecurityInsight reads nothing from it
            $msg += ' Not in this tenant, so nothing to grant: {0}.' -f ((@($absent | ForEach-Object { '{0} ({1})' -f $_.Permission, $_.Resource })) -join ', ')
        }
        New-SIInstallResult -Message $msg
    }

    $t['container-jobs'] = {
        param($ctx)
        $n = $ctx.Names
        $list = { Get-SIInstallJobNames -Ctx $ctx -ResourceGroup $n.ResourceGroup }
        # an engine is there with its scheduled job, or -- queue scaling, #475 -- with its producer AND worker
        $check = { param($have) $w = New-Object System.Collections.Generic.List[string]; $m = New-Object System.Collections.Generic.List[string]
            foreach ($e in @($ctx.Engines)) { $s = Get-SIInstallEngineJobs -Engine $e -Have $have; foreach ($x in $s.Jobs) { $w.Add($x) }; if (-not $s.Present) { $m.Add((Get-SIInstallJobName -Engine $e)) } }
            [pscustomobject]@{ Want = $w.ToArray(); Missing = $m.ToArray() } }
        $have = @(& $list)
        $c = & $check $have; $want = @($c.Want); $missing = @($c.Missing)
        if ($missing.Count -and -not $ctx.Cache.Contains('bootstrapRan')) {
            $null = Invoke-SIInstallBootstrap -Ctx $ctx -SkipImageBuild
            $have = @(& $list); $c = & $check $have; $want = @($c.Want); $missing = @($c.Missing)
        }
        if ($missing.Count) {
            throw (New-SIInstallFailure -Message ('These engine jobs were not created: {0}.' -f ($missing -join ', ')) -ActionText 'Run the install command again: it re-runs the container setup for the missing jobs.' -Command $ctx.ResumeCommand)
        }
        $ctx.Facts['jobs'] = $want
        if ($ctx.AwaitLicence) {
            # framework INSTALL-1: Pro without a licence runs NOTHING -- every scheduled job is parked (Manual, its schedule
            # remembered, marked si-awaits-licence); the updater switches them back on once the licence is assigned
            $parked = Set-SIInstallJobsAwaitLicence -Ctx $ctx
            $ctx.Facts['awaitingLicence'] = $true
            return (New-SIInstallResult -Message ('{0} engine jobs are ready and wait for the licence ({1} schedules paused until it is assigned).' -f $want.Count, $parked.Count) -Detail ([ordered]@{ jobs = $want; parked = @($parked) }))
        }
        $sched = Get-SIInstallSchedules -RunHourUtc ([int]$ctx.Values['runHourUtc'])
        New-SIInstallResult -Message ('{0} engine jobs, daily from {1:00}:00 UTC.' -f $want.Count, [int]$ctx.Values['runHourUtc']) -Detail ([ordered]@{ jobs = $want; firstSchedule = $sched['ScheduleEndpoint'] })
    }

    $t['support-app-access'] = {
        param($ctx)
        $app = [string]$ctx.Values['supportAppId']
        if (-not $app) { return (New-SIInstallResult -State 'skipped' -Message 'No Invardia Support app was given: no support access is granted.') }
        $level = if ($ctx.Values['supportAccess']) { [string]$ctx.Values['supportAccess'] } else { 'troubleshoot' }
        $r = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'setup/Grant-SISupportAccess.ps1' -Arguments ([ordered]@{ AppId = $app; Level = $level; SqlServer = (Get-SIInstallSqlFqdn -Ctx $ctx); SqlDatabase = $script:SIInstallProDatabase; SubscriptionId = [string]$ctx.Values['subscriptionId']; ResourceGroupName = $ctx.Names.ResourceGroup; KeepWithdrawal = $true })
        $self = './setup/Grant-SISupportAccess.ps1 -AppId {0} -Level {1}' -f $app, $level
        # THE SUPPORT APP AFTER THE INSTALL: A STANDING READ-ONLY USER, ADMIN ONLY JUST IN TIME (both editions -- support is
        # never Pro-only, framework PRO-COMMUNITY-SAME; framework SECAUDIT-1a, #1374) -- whoever runs the install, and
        # whatever the script above could do: the just-in-time support grant (its own database user in si_support_read, the
        # signed procedures, the consent) made NOW (while the install is still the server's administrator) and read back.
        # NEVER db_owner, NEVER the SQL admin group. Never fails the install: what is not in place is a warning with the
        # command that makes it.
        $sd = $null
        if (Get-Command -Name Set-SIInstallSupportAppDatabase -ErrorAction SilentlyContinue) { $sd = Set-SIInstallSupportAppDatabase -Ctx $ctx }
        $dbText = if ($sd) { ' ' + [string]$sd.Message } else { '' }
        $dbCmd = if ($sd -and -not $sd.Ok) { @(@(Get-SIInstallSupportAppDatabaseCommand -Ctx $ctx) | Where-Object { $_ -ne $self }) } else { @() }
        $dbBad = [bool]($sd -and -not $sd.Ok)
        if ($r.Error) {
            return (New-SIInstallResult -State 'warning' -Message (('Support access was not granted: {0}' -f $r.Error) + $dbText) `
                -Action ([ordered]@{ text = 'When the Invardia Support app exists in your tenant, run in this install''s folder:'; command = (@($self) + $dbCmd) -join "`n" }) -Detail @{ log = (Get-SIInstallTail $r.Text) })
        }
        if ($r.ExitCode -ne 0) {
            $tasks = @(Get-SIInstallTaskLines -Lines $r.Text)
            return (New-SIInstallResult -State 'warning' -Message (('Support access ({0}) is partly granted; the rest needs someone with more rights.' -f $level) + $dbText) `
                -Action ([ordered]@{ text = 'Ask an administrator to do the following (or to run the same command in this install''s folder):'; command = (@($tasks) + @($self) + $dbCmd) -join "`n" }) -Detail @{ log = (Get-SIInstallTail $r.Text) })
        }
        if ($dbBad) {
            return (New-SIInstallResult -State 'warning' -Message (('The Invardia Support app has {0} access, but its just-in-time database access (its own read-only database user and the signed support grant) is not in place.' -f $level) + $dbText) `
                -Action ([ordered]@{ text = 'Run in this install''s folder, as an administrator of the database server:'; command = (@($self) + $dbCmd) -join "`n" }))
        }
        if ($sd -and $sd.LevelNone) { return (New-SIInstallResult -State 'skipped' -Message ([string]$sd.Message)) }
        New-SIInstallResult -Message (('The Invardia Support app has {0} access.' -f $level) + $dbText)
    }

    # MAIL-1: the shared mailbox (default) -- created when asked, SecurityInsight's identities may send ONLY as it
    # (Exchange RBAC for Applications), verified. setup/Set-SIMail.ps1 does it; without Exchange rights it hands the
    # one command to the Exchange administrator. Never fails the install: mail can be set up afterwards (Settings >
    # E-mail > Set up mail, or the same command).
    $t['mail'] = {
        param($ctx)
        $mm = if ([string]$ctx.Values['mailMode']) { [string]$ctx.Values['mailMode'] } else { 'none' }
        if ($mm -eq 'none') { return (New-SIInstallResult -State 'skipped' -Message 'No e-mail: SecurityInsight sends no mail (Settings > E-mail sets it up later).') }
        if ($mm -eq 'smtp') { return (New-SIInstallResult -Message ('Mail goes through your SMTP relay {0}:{1}.' -f $ctx.Values['smtpServer'], $ctx.Values['smtpPort'])) }
        # #876: a tenant WITHOUT Exchange Online (the preflight read its subscriptions) has no mailbox to send from: that is
        # information, never a warning -- mail is set up later in Get Started (an SMTP relay, or once Exchange Online is there)
        if ($null -ne $ctx.Facts['exchangeOnline'] -and -not [bool]$ctx.Facts['exchangeOnline']) {
            return (New-SIInstallResult -State 'skipped' -Message (Get-SIInstallNoExchangeText))
        }
        $box = Get-SIInstallMailbox -Ctx $ctx
        $rg = $ctx.Names.ResourceGroup; $subId = [string]$ctx.Values['subscriptionId']
        $create = if ($null -ne $ctx.Values['mailboxCreate']) { [bool]$ctx.Values['mailboxCreate'] } else { $true }
        $cmd = './setup/Set-SIMail.ps1 -SharedMailbox {0} -SubscriptionId {1} -ResourceGroup {2} -UseSignedInAccount -Apply{3}' -f $box, $subId, $rg, $(if (-not $create) { ' -CreateMailbox $false' } else { '' })
        if (-not $box) {
            return (New-SIInstallResult -State 'warning' -Message 'No shared mailbox address is known (mailFrom), so mail is not set up yet.' `
                -Action ([ordered]@{ text = 'Your Exchange administrator sets it up with (in this install''s folder):'; command = ($cmd -replace '-SharedMailbox  ', '-SharedMailbox <address> ') }))
        }
        $out = Join-Path ([IO.Path]::GetTempPath()) ('si-install-mail-{0}.json' -f [guid]::NewGuid().ToString('n'))
        # #564 (PIM's install at customer I): a slow external readiness never holds the install -- Exchange gets a SHORT wait here
        # (Set-SIMail waits up to 15 minutes per action on its own); what is not ready yet is deferred to Get Started.
        $args_ = [ordered]@{ Mode = 'sharedMailbox'; TenantId = [string]$ctx.Values['tenantId']; SharedMailbox = $box; CreateMailbox = $create
                             SubscriptionId = $subId; ResourceGroup = $rg; UseSignedInAccount = $true; Apply = $true; OutFile = $out
                             TimeoutSeconds = $script:SIInstallMailTimeoutSeconds }
        # the installer's own mailbox is the "outside the scope" probe -- only when the installer is a PERSON: an
        # application has no mailbox (its "name" here is its client id)
        if ([string]$ctx.Facts['userPrincipalName'] -and -not (Test-SIInstallSignedInAsApp -Ctx $ctx)) { $args_.ProbeMailbox = [string]$ctx.Facts['userPrincipalName'] }
        $r = Invoke-SIInstallScript -Ctx $ctx -RelativePath 'setup/Set-SIMail.ps1' -Arguments $args_
        $res = $null; try { if (Test-Path -LiteralPath $out) { $res = [IO.File]::ReadAllText($out) | ConvertFrom-Json } } catch { }
        Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
        $ctx.Facts['mailFrom'] = $box
        if (-not $r.Error -and $r.ExitCode -eq 0) { return (New-SIInstallResult -Message ('SecurityInsight sends as the shared mailbox {0}, and only as it (verified).' -f $box) -Detail ([ordered]@{ mailbox = $box })) }
        $cmds = @(@($res.commands) | Where-Object { $_ })
        $text = if ($r.ExitCode -eq 2) { 'Creating the mailbox and the Exchange permission needs an Exchange administrator (the Exchange Administrator role). Ask them to run, in this install''s folder:' }
                else { 'Mail is deferred -- finish it in Get Started (the web app), or run (or ask your Exchange administrator to run), in this install''s folder:' }
        # the mailbox is not there and may not be made: the same command alone would stop again, so what to do first is said
        if (-not $create -and $res -and $res.mailboxMissing) {
            $text = 'Make the shared mailbox {0} in Exchange yourself and then run the command below in this install''s folder -- or leave out -CreateMailbox $false, and the command makes the mailbox too (this needs the Exchange Administrator role):' -f $box
        }
        New-SIInstallResult -State 'warning' -Message ('The shared mailbox {0} is not ready yet{1} The install goes on; mail is deferred -- finish it in Get Started.' -f $box, $(if ($res -and $res.reason) { ': ' + $res.reason + '.' } else { '.' })) `
            -Action ([ordered]@{ text = $text; command = (@($cmd) + $(if ($cmds.Count) { @('# or, in Exchange Online PowerShell:') + $cmds } else { @() })) -join "`n" }) `
            -Detail ([ordered]@{ mailbox = $box; log = $(if ($r.Text) { Get-SIInstallTail $r.Text } else { '' }) })
    }

    # #866: the storage account and the Key Vault were CREATED private (the infrastructure step): their private endpoints
    # and zones NOW, then the DNS check from this machine -- before the vault's first secret is written. Not resolving yet:
    # the install stops with the exact hub DNS records, and the install command continues from here.
    $t['private-network-data'] = {
        param($ctx)
        $v = $ctx.Values; $n = $ctx.Names
        $i = Get-SIInstallInfra -Ctx $ctx
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f [string]$v['subscriptionId'], $n.ResourceGroup
        $kvId = '{0}/providers/Microsoft.KeyVault/vaults/{1}' -f $rgId, $n.KeyVault
        $g = Invoke-SIInstallPrivateDataGate -Ctx $ctx -KeyVaultId $kvId -StorageAccountId ([string]$i['StorageAccountResourceId']) -What 'the storage account and the Key Vault'
        New-SIInstallResult -Message $g.Message -Detail ([ordered]@{ lines = @($g.Lines) })
    }

    # FRAMEWORK INSTALLER RULE 11b (Invardia 2026-11-04): "The container registry of a private install is private from birth
    # too ... Premium + private endpoint + the azurecr zone in the preflight from the first create, images built inside the
    # network, admin user OFF, pulls by managed identity." BEFORE the container setup builds its first image: the registry
    # created private (or a FOUND one -- Basic, public, admin user on, from an earlier release -- converged), its private
    # endpoint + privatelink.azurecr.io + the DNS check from this machine, and its agent pool in the network. Runs on every
    # run of a private install (rule 11: "ENFORCE IT EVERY RUN").
    $t['private-network-registry'] = {
        param($ctx)
        $v = $ctx.Values; $n = $ctx.Names
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f [string]$v['subscriptionId'], $n.ResourceGroup
        $regId = '{0}/providers/Microsoft.ContainerRegistry/registries/{1}' -f $rgId, $n.Acr
        $a = [ordered]@{ Target = (Get-SIInstallPrivateNetworkTarget -Values $v -ResourceGroupId $rgId)
                         Location = $(if ([string]$ctx.Facts['vnetLocation']) { [string]$ctx.Facts['vnetLocation'] } else { [string]$v['location'] })
                         RegistryLocation = [string]$v['location']; RegistryId = $regId; EndpointsSubnetId = [string]$ctx.Facts['endpointsSubnetId'] }
        if ($ctx.Seams -and $ctx.Seams.Contains('Resolve') -and $ctx.Seams['Resolve'] -is [scriptblock]) { $a['Resolve'] = $ctx.Seams['Resolve'] }
        $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Invoke-SIPrivateNetworkRegistry' -Arguments $a
        if (-not $r.Ok) {
            throw (New-SIInstallFailure -Message ('Private network: the container registry {0} could not be made private: {1}. No image is built before it is.' -f $n.Acr, $r.Error) `
                -ActionText 'Fix the cause (the line above), then run the install command again: it continues from this step.' -Command $ctx.ResumeCommand)
        }
        $lines = @($r.Value.Lines)
        foreach ($l in $lines) { Write-SIInstallConsole -Ctx $ctx -Text ('  ' + $l) -Color Gray }
        # #1087: the build subnet has no outbound path and is the customer's (never changed): ONE customer step, no pool made
        if ($r.Value.PoolBlocked) {
            throw (New-SIInstallFailure -Message ('Private network: the container registry {0} is private, but its build agent pool is not made: {1}. No image is built before it is.' -f $n.Acr, [string]$r.Value.OutboundStep) `
                -ActionText ('Your step: {0}.' -f [string]$r.Value.OutboundStep) -Command $ctx.ResumeCommand -Detail @{ lines = $lines })
        }
        if (-not $r.Value.NetworkShapeOk -or -not $r.Value.EndpointsOk -or -not $r.Value.PoolOk) {
            throw (New-SIInstallFailure -Message ('Private network: the container registry {0} is not private yet -- {1}' -f $n.Acr, (@($lines | Select-Object -First 12) -join '; ')) `
                -ActionText 'Run the install command again: it continues from this step (what is there is kept). No image is built in a registry that is not private.' -Command $ctx.ResumeCommand `
                -Detail @{ lines = $lines; handOff = @($r.Value.HandOff) })
        }
        if (-not $r.Value.Gate.Ok) {
            $recs = @($r.Value.Gate.Records | ForEach-Object { '{0}  A  {1}   (zone {2}, name {3})' -f $_.Fqdn, $_.Ip, $_.Zone, $_.Name })
            throw (New-SIInstallFailure -Message ('Private network: the container registry {0} is private, with its private endpoint -- but this machine does not resolve its names to the private addresses yet ({1}). The install waits here: no image is built before it can.' -f $n.Acr, (@($r.Value.Gate.Failed) -join ', ')) `
                -ActionText ('Ask your network team to add these DNS records where your network resolves (your hub''s privatelink.azurecr.io zone, or your DNS resolver), then run the install command again: it checks again from this machine and continues. ' + ($recs -join '; ')) `
                -Command $ctx.ResumeCommand -Detail @{ lines = $lines; records = $recs })
        }
        $ctx.Facts['acrAgentPool'] = [string]$r.Value.AgentPool
        $msg = 'Private network: container registry {0} is private (Premium, public access disabled{3}), reached through its private endpoint; this machine resolves {1} to the private addresses; image builds run on its agent pool {2} inside your network.' -f $n.Acr, (@($r.Value.Gate.Names) -join ', '), $r.Value.AgentPool, $(if ($r.Value.RegistryOk) { ', ' + $r.Value.AdminText })
        if (-not $r.Value.RegistryOk) {
            # the network shape is there; only the admin user waits for a job or app that still pulls with its password
            return (New-SIInstallResult -State 'warning' -Message ($msg + ' ' + [string]@($lines)[0]) -Detail ([ordered]@{ lines = $lines }))
        }
        New-SIInstallResult -Message $msg -Detail ([ordered]@{ lines = $lines })
    }

    # #681: PRIVATE NETWORKING (an option). The subnets come BEFORE the container setup -- the environment is created in
    # the network -- and the private endpoints, private DNS and the closing of the public endpoints come at the END, after
    # every step that still reaches the database, the vault or the storage from this machine.
    $t['private-network-subnets'] = {
        param($ctx)
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f [string]$ctx.Values['subscriptionId'], $ctx.Names.ResourceGroup
        $target = Get-SIInstallPrivateNetworkTarget -Values $ctx.Values -ResourceGroupId $rgId
        $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Invoke-SIPrivateNetworkSubnets' -Arguments ([ordered]@{ Target = $target; Location = [string]$ctx.Values['location'] })
        if (-not $r.Ok) {
            throw (New-SIInstallFailure -Message ('The subnets in your virtual network could not be prepared: {0}' -f $r.Error) `
                -ActionText 'Give the address ranges for the subnets (appsSubnetPrefix: at least a /27, endpointsSubnetPrefix) -- or an address range for SecurityInsight''s own network (vnetAddressPrefix, at least a /25) -- or let your network team create them, then run the install command again: it continues from this step.' -Command $ctx.ResumeCommand)
        }
        $ctx.Facts['appsSubnetId'] = [string]$r.Value.AppsSubnetId; $ctx.Facts['endpointsSubnetId'] = [string]$r.Value.EndpointsSubnetId
        $ctx.Facts['vnetLocation'] = [string]$r.Value.Location
        if (-not $r.Value.Ok) { return (New-SIInstallResult -State 'warning' -Message ((@($r.Value.Lines) -join '; ') + '.') -Action ([ordered]@{ text = 'Run the install command again: it checks the subnets again.'; command = $ctx.ResumeCommand })) }
        # #866 item 5: the peering with the hub ONLY when the customer turned peerToHub on (their approval) and named the hub;
        # the rights are read before any change, and never half a peering. Otherwise it is on the network hand-off list.
        if ([bool]$target.PeerToHub) {
            $pr = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Invoke-SIPrivateNetworkPeering' -Arguments ([ordered]@{ Target = $target })
            $pl = if ($pr.Ok) { @($pr.Value.Lines) } else { @(('the peering with the hub could not be made: {0}' -f $pr.Error)) }
            if (-not $pr.Ok -or -not $pr.Value.Ok) {
                return (New-SIInstallResult -State 'warning' -Message (((@($r.Value.Lines) + $pl) -join '; ') + '.') `
                    -Action ([ordered]@{ text = 'The install goes on without the peering: it is on the network hand-off list at the end of the install for your network team (or give the installing identity Network Contributor on both networks and run the install command again).'; command = $ctx.ResumeCommand }) `
                    -Detail ([ordered]@{ appsSubnetId = $ctx.Facts['appsSubnetId']; endpointsSubnetId = $ctx.Facts['endpointsSubnetId']; peering = $pl }))
            }
            return (New-SIInstallResult -Message (((@($r.Value.Lines) + $pl) -join '; ') + '.') -Detail ([ordered]@{ appsSubnetId = $ctx.Facts['appsSubnetId']; endpointsSubnetId = $ctx.Facts['endpointsSubnetId']; peering = $pl }))
        }
        New-SIInstallResult -Message ((@($r.Value.Lines) -join '; ') + '.') -Detail ([ordered]@{ appsSubnetId = $ctx.Facts['appsSubnetId']; endpointsSubnetId = $ctx.Facts['endpointsSubnetId'] })
    }

    $t['private-network'] = {
        param($ctx)
        $v = $ctx.Values; $n = $ctx.Names; $sub = [string]$v['subscriptionId']
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $sub, $n.ResourceGroup
        $target = Get-SIInstallPrivateNetworkTarget -Values $v -ResourceGroupId $rgId
        $infra = Get-SIInstallInfra -Ctx $ctx
        $peSubnet = [string]$ctx.Facts['endpointsSubnetId']
        if (-not $peSubnet) { $peSubnet = '{0}/subnets/{1}' -f $target.VnetId, $target.EndpointsSubnetName }
        $a = [ordered]@{ Target = $target; Location = $(if ([string]$ctx.Facts['vnetLocation']) { [string]$ctx.Facts['vnetLocation'] } else { [string]$v['location'] }); EndpointsSubnetId = $peSubnet
                         KeyVaultId = [string]$ctx.Facts['keyVaultId']; StorageAccountId = [string]$infra['StorageAccountResourceId']
                         RegistryId = ('{0}/providers/Microsoft.ContainerRegistry/registries/{1}' -f $rgId, $n.Acr); EnvironmentId = [string]$ctx.Facts['containerEnvironmentId'] }
        if (($ctx.Data -or $ctx.Pro) -and [string]$ctx.Facts['sqlServerId']) { $a.SqlServerId = [string]$ctx.Facts['sqlServerId'] }
        # #681 (owner 2026-10-19: "same config as pim"): the in-network SQL identity id-si-sql, a member of the admin group,
        # BEFORE the database closes -- after the close, support reaches the database only from inside, through a one-time job
        # signed in as it (setup\Invoke-SISupportSqlAccessJob.ps1). The Support app's own READ-ONLY database user was made by
        # the install's support-access step, while this machine still reached the database.
        $miNote = ''
        if ($a.Contains('SqlServerId') -and (Get-Command -Name Get-SIInstallSupportAppAdminGroupId -ErrorAction SilentlyContinue)) {
            $mi = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Invoke-SIPrivateNetworkSqlIdentity' -Arguments ([ordered]@{ ResourceGroupId = $rgId; Location = [string]$v['location'] })
            $gid = ''; try { $gid = Get-SIInstallSupportAppAdminGroupId -Ctx $ctx } catch { $gid = '' }
            if (-not $mi.Ok -or -not $mi.Value.Ok) { $miNote = (' The in-network SQL identity {0} is not ready ({1}) -- Invardia support makes it with setup\Set-SIPrivateNetworking.ps1 -Steps sql-identity.' -f (Get-SIPrivateNetworkNames).SqlIdentity, $(if ($mi.Error) { $mi.Error } else { (@($mi.Value.Line)) -join '' })) }
            elseif (-not $gid) { $miNote = (' The in-network SQL identity {0} is made, but the database admin group was not found to add it to.' -f (Get-SIPrivateNetworkNames).SqlIdentity) }
            else {
                # #564: NOT a GetNewClosure() -- a closure cannot see the helpers setup dot-sourced (Invoke-SIInstallGraph); the
                # block reads the install's context through this scope, under a name the callee does not use
                $siPnGraphCtx = $ctx
                $graph = { param($m, $u, $b) Invoke-SIInstallGraph -Ctx $siPnGraphCtx -Method $m -Uri $u -Body $b }
                # #1092: the admin group was made minutes ago (the database steps) -- a 404 on it is Entra replication: waited
                # for and tried again for up to 5 minutes (said in the log), then read back; only past that a warning
                $mm = Set-SISqlAdminGroupMember -Graph $graph -GroupId $gid -ServicePrincipalId ([string]$mi.Value.PrincipalId) -Apply -Sleep $ctx.Seams.Sleep -Print { param($t) Write-SIInstallConsole -Ctx $siPnGraphCtx -Text $t -Color DarkGray }
                if ($mm.State -notin 'present', 'added') { $miNote = (' The in-network SQL identity {0} is not a member of the database admin group yet ({1}).' -f (Get-SIPrivateNetworkNames).SqlIdentity, $mm.Detail) }
            }
        }
        # #1095: THE RETURN ROUTE of SecurityInsight's own spoke (rt-si on the apps subnet: each range your people browse from
        # -> your hub firewall), only from the answers returnRouteRanges + returnRouteNextHop; a customer's network is never
        # changed (the hand-off item instead). This step runs again on the next run until it ends ok, so answers given later
        # with -Resume are made then.
        $rrLines = @(); $rrNote = ''
        $rr = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Invoke-SIPrivateNetworkReturnRoute' -Arguments ([ordered]@{ Target = $target; Location = [string]$a.Location })
        if ($rr.Ok -and $rr.Value) {
            $rrLines = @([string]$rr.Value.Line)
            if (-not $rr.Value.Ok) { $rrNote = ' ' + [string]$rr.Value.Line + '.' }
            if (Get-Command -Name Write-SIInstallConsole -ErrorAction SilentlyContinue) { Write-SIInstallConsole -Ctx $ctx -Text ('  ' + [string]$rr.Value.Line) -Color $(if ($rr.Value.Ok) { 'Gray' } else { 'Yellow' }) }
        } elseif (-not $rr.Ok) { $rrNote = (' The return route could not be made: {0}.' -f $rr.Error) }
        $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Invoke-SIPrivateNetworkEndpoints' -Arguments $a
        $cmd = './setup/Set-SIPrivateNetworking.ps1 -ResourceGroup {0} -VnetId {1}' -f $n.ResourceGroup, $target.VnetId
        if (-not $r.Ok) {
            return (New-SIInstallResult -State 'warning' -Message ('The private endpoints could not be made: {0}. The install works as it is; its public endpoints are NOT closed.' -f $r.Error) `
                -Action ([ordered]@{ text = 'Run the install command again (this step is safe to repeat), or have Invardia support finish it with (it shows the plan first):'; command = $cmd }))
        }
        $lines = @($rrLines) + @($r.Value.Lines)
        if (-not $r.Value.Ok) {
            return (New-SIInstallResult -State 'warning' -Message ('Private network: not everything is in place -- {0}.' -f ($lines -join '; ')) `
                -Action ([ordered]@{ text = 'Run the install command again (this step is safe to repeat), or have Invardia support finish it with (it shows the plan first):'; command = $cmd }) -Detail ([ordered]@{ lines = $lines }))
        }
        # #866: THE NETWORK HAND-OFF -- the exact list for the customer's network team (read from Azure, never a write), and
        # the hub owner's script, written next to the install's state and recorded in this step's result for Invardia
        $ho = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Invoke-SIPrivateNetworkHandOff' -Arguments ([ordered]@{
            Target = $target; EnvironmentId = [string]$ctx.Facts['containerEnvironmentId']; InsideNames = @($r.Value.InsideNames)
            Notes = @($r.Value.HandOff); CloseCommand = $(if ($r.Value.Closed) { '' } else { $ctx.ResumeCommand })
            Directory = $(if ([string]$ctx.StateDirectory) { [IO.Path]::Combine([string]$ctx.StateDirectory, 'network-hand-off') } else { '' }); TenantId = [string]$v['tenantId'] })
        $hoLines = if ($ho.Ok -and $ho.Value) { @($ho.Value.HandOff.Lines) } else { @(('the network hand-off could not be read: {0}' -f $ho.Error)) }
        $hoOpen = if ($ho.Ok -and $ho.Value) { [int]$ho.Value.HandOff.Open } else { 1 }
        $hoFiles = if ($ho.Ok -and $ho.Value) { @($ho.Value.ListPath, $ho.Value.ScriptPath) | Where-Object { $_ } } else { @() }
        if (Get-Command -Name Write-SIInstallConsole -ErrorAction SilentlyContinue) { foreach ($l in $hoLines) { Write-SIInstallConsole -Ctx $ctx -Text $l -Color Yellow } }
        $hoDetail = [ordered]@{ lines = $lines; networkHandOff = $hoLines; networkHandOffFiles = @($hoFiles); handOffOpen = $hoOpen }
        $hoText = 'Hand the network hand-off list to your network team{0}: SecurityInsight wrote nothing on your hub -- the peering and the DNS records there are theirs.' -f $(if (@($hoFiles).Count) { ' (' + (@($hoFiles) -join ', ') + ')' } else { ' (in this step''s detail)' })
        # #866 (PIM's verify-inside): the names did not resolve to private addresses from inside -- the public endpoints are
        # LEFT OPEN (never a closed resource nothing can reach) and the install ends with ONE customer action
        if (-not $r.Value.Closed) {
            $hoDetail['insideCheck'] = @($r.Value.InsideCheck.Lines)
            return (New-SIInstallResult -State 'warning' -Message ('Private network: the private endpoints and private DNS are in place, but the public endpoints of the database, the storage and the Key Vault are STILL OPEN -- the names do not resolve to private addresses from inside your network yet ({0}).' -f ((@($r.Value.InsideCheck.Failed) | Where-Object { $_ }) -join ', ')) `
                -Action ([ordered]@{ text = ($hoText + ' After your hub changes, run the install command again from a machine in that network: it checks again and closes the public endpoints.'); command = $ctx.ResumeCommand }) `
                -Detail $hoDetail)
        }
        # #1091: the database is closed -- a rule that lets every Azure address in (AllowAllWindowsAzureIps, left from before
        # the install went private) is taken away and read back; the install itself never makes it on a private install
        if ($a.Contains('SqlServerId') -and (Get-Command -Name Remove-SIInstallSqlAzureServicesRule -ErrorAction SilentlyContinue)) {
            $fwLine = Remove-SIInstallSqlAzureServicesRule -Ctx $ctx
            if ($fwLine) {
                $lines += $fwLine; $hoDetail['lines'] = $lines
                if ($fwLine -notlike '*removed (read back)*') {
                    return (New-SIInstallResult -State 'warning' -Message ('Private network: the private endpoints are in place and the public endpoints closed, but {0}.' -f $fwLine) `
                        -Action ([ordered]@{ text = 'Run the install command again (this step is safe to repeat; it takes the rule away), or delete it in the Azure portal: SQL servers > the server > Security > Networking > Firewall rules:'; command = $ctx.ResumeCommand }) -Detail $hoDetail)
                }
            }
        }
        $okMsg = ('Private network: {0} private endpoint(s), private DNS in place, the public endpoints of the database, the storage and the Key Vault closed. From now on SecurityInsight is reached from your network only, and it stays that way -- run later setup commands from a machine in that network.' -f @($lines | Where-Object { $_ -like 'private endpoint *' }).Count)
        # the container registry is closed by the update (its image builds must run inside first): never silent while it is open
        switch ([string](Get-SIInstallProp $r.Value 'RegistryAccess')) {
            'open'    { $okMsg += (' One door is left: the container registry {0}, with SecurityInsight''s program images, can be reached from the internet until the update closes it. The update does that by itself, and says so when it can''t.' -f $n.Acr) }
            'unknown' { $okMsg += (' The container registry {0} could not be read, so it is not known whether it can be reached from the internet: look at it in the Azure portal under Networking.' -f $n.Acr) }
        }
        if ($miNote) { return (New-SIInstallResult -State 'warning' -Message ($okMsg + $miNote) -Action ([ordered]@{ text = 'Have Invardia support finish it with (it shows the plan first):'; command = ($cmd + ' -Steps sql-identity') }) -Detail $hoDetail) }
        if ($rrNote) { return (New-SIInstallResult -State 'warning' -Message ($okMsg + $rrNote) -Action ([ordered]@{ text = 'Run the install command again (this step is safe to repeat), or have Invardia support finish it with (it shows the plan first):'; command = ($cmd + (' -ReturnRouteRanges {0} -ReturnRouteNextHop {1} -Steps return-route' -f (@($target.ReturnRouteRanges) -join ','), $target.ReturnRouteNextHop)) }) -Detail $hoDetail) }
        if ($hoOpen) { return (New-SIInstallResult -State 'warning' -Message ($okMsg + ' Your users reach the web app once your network team has done its part of the hand-off.') -Action ([ordered]@{ text = $hoText; command = '' }) -Detail $hoDetail) }
        New-SIInstallResult -Message $okMsg -Detail $hoDetail
    }

    # #683: CUSTOMER-MANAGED KEYS (an option): after the database and the updater, so every resource it encrypts is there.
    $t['customer-managed-keys'] = {
        param($ctx)
        $v = $ctx.Values; $n = $ctx.Names; $sub = [string]$v['subscriptionId']
        $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f $sub, $n.ResourceGroup
        $infra = Get-SIInstallInfra -Ctx $ctx
        $vaultId = if ("$($v['cmkKeyVaultId'])".Trim()) { "$($v['cmkKeyVaultId'])".Trim() } else { [string]$ctx.Facts['keyVaultId'] }
        $la = if ("$($v['cmkLogAnalytics'])".Trim()) { "$($v['cmkLogAnalytics'])".Trim() } else { 'off' }
        # a new Log Analytics cluster has to be in the workspace's region: the one the infrastructure was made in
        $a = [ordered]@{ ResourceGroupId = $rgId; Location = $(if ([string]$infra['Location']) { [string]$infra['Location'] } else { [string]$v['location'] }); KeyVaultId = $vaultId; KeyName = [string]$v['cmkKeyName']
                         StorageAccountId = [string]$infra['StorageAccountResourceId']; WorkspaceId = [string]$infra['WorkspaceResourceId']; LogAnalytics = $la; ClusterId = [string]$v['logAnalyticsClusterId'] }
        if (($ctx.Data -or $ctx.Pro) -and [string]$ctx.Facts['sqlServerId']) { $a.SqlServerId = [string]$ctx.Facts['sqlServerId'] }
        $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Invoke-SICustomerKeySetup' -Arguments $a
        $cmd = './setup/Set-SICustomerManagedKeys.ps1 -ResourceGroup {0}{1}' -f $n.ResourceGroup, $(if ($la -ne 'off') { ' -LogAnalytics ' + $la + $(if ($a.ClusterId) { ' -ClusterId ' + $a.ClusterId } else { '' }) } else { '' })
        if (-not $r.Ok) {
            return (New-SIInstallResult -State 'warning' -Message ('Your own encryption key could not be set up: {0}. Your data stays encrypted with Microsoft-managed keys.' -f $r.Error) `
                -Action ([ordered]@{ text = 'Run the install command again (this step is safe to repeat), or have Invardia support finish it with (it shows the plan first):'; command = $cmd }))
        }
        $lines = @($r.Value.Lines)
        if (-not $r.Value.Ok) {
            return (New-SIInstallResult -State 'warning' -Message ('Your own encryption key: not everything is in place -- {0}. What is not switched stays encrypted with Microsoft-managed keys.' -f ($lines -join '; ')) `
                -Action ([ordered]@{ text = 'Run the install command again (this step is safe to repeat), or have Invardia support finish it with:'; command = $cmd }) -Detail ([ordered]@{ lines = $lines }))
        }
        if ($r.Value.Pending) {
            return (New-SIInstallResult -State 'warning' -Message ('Your own encryption key is in use for the database and the storage. {0}' -f (@($lines | Where-Object { $_ -like '*still being made*' }) -join ' ')) `
                -Action ([ordered]@{ text = 'When the Log Analytics cluster is ready (up to two hours), link the workspace -- run the install command again, or:'; command = ($cmd + ' -Apply -Steps log-analytics') }) -Detail ([ordered]@{ lines = $lines }))
        }
        New-SIInstallResult -Message ('Your own encryption key is in use: {0}.' -f ($lines -join '; ')) -Detail ([ordered]@{ lines = $lines })
    }

    $t['first-run'] = {        param($ctx)
        if ($ctx.AwaitLicence) { return (New-SIInstallResult -State 'skipped' -Message $script:SIAwaitLicenceText) }
        $waiting = @($ctx.State['pending'].Keys | Where-Object { $_ -in 'grants-outside-rg', 'api-permissions' })
        $hour = [int]$ctx.Values['runHourUtc']
        if ($waiting.Count) {
            return (New-SIInstallResult -State 'skipped' -Message ('The first run waits for the grants above; the daily schedule ({0:00}:00 UTC) runs it once they are made.' -f $hour))
        }
        $rg = $ctx.Names.ResourceGroup; $subId = [string]$ctx.Values['subscriptionId']
        # 3.1.107 (owner decision 3ef43d9b): the engine holds no job right on the resource group -- a job of another identity is
        # started only through its queue, which the updater's own run switches on. That run goes FIRST, waited for (once; the
        # end of the install then starts it no more). Never fails the step; a switch still off is said.
        $qs = $null
        if (($ctx.Data -or $ctx.Pro) -and (Get-Command -Name Wait-SIInstallQueueStartOn -ErrorAction SilentlyContinue)) {
            $qs = Wait-SIInstallQueueStartOn -Ctx $ctx
            Write-SIInstallConsole -Ctx $ctx -Text ('   the queue start of the jobs of another identity: {0}' -f $qs.Why) -Color $(if ($qs.On) { 'DarkGray' } else { 'Yellow' })
        }
        # A new install runs as ONE pipeline (caj-si-flow): the first run is "Run the pipeline now" -- the flow job started
        # once with SI_FLOW_FORCE=1 on top of its own environment (Collect, Correlate, Deliver, one after the other). The
        # start goes through ARM /start with the job's full container template: 'az containerapp job start --env-vars'
        # can REPLACE the container's environment. (Before 2026-10-06 the first run started the privilege-tier
        # classifier, a job that exists only with Azure OpenAI -- the Community rehearsal had none.)
        $flowJob = Get-SIInstallJobName -Engine 'flow'
        $fj = (Invoke-SIInstallArmTry -Ctx $ctx -Command 'Get-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $flowJob })).Value
        $c0 = @(Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp $fj 'properties') 'template') 'containers') | Select-Object -First 1
        if ($fj -and $c0) {
            $body = Get-SIInstallFlowStartBody -Container $c0 -Env ([ordered]@{ SI_FLOW_FORCE = '1'; SI_FLOW_TRIGGER = 'manual'; SI_AUDIT_STARTED_BY = 'installer' })
            # #521: ARM POST <job>/start with the execution's own template (Start-SIContainerAppJob -Template), no az rest
            $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Start-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $flowJob; Template = $body })
            if ($r.Ok) {
                $exec = $null; try { $exec = [string](Get-SIInstallProp $r.Value 'name') } catch { }
                $ctx.Facts['firstRunExecution'] = $exec; $ctx.Facts['firstRunStarted'] = $(if ($exec) { $exec } else { $flowJob })
                return (New-SIInstallResult -Message ('The first run started: the whole pipeline (Collect, Correlate, Deliver) runs now{0}, and then every day.' -f $(if ($exec) { ' -- execution ' + $exec } else { '' })) `
                    -Detail ([ordered]@{ job = $flowJob; execution = $exec; logs = ('Azure portal: Container Apps jobs > {0} (resource group {1}) > Execution history > {2} > Console logs' -f $flowJob, $rg, $exec) }))
            }
            # #564: a portal path or the install itself -- never an az command
            return (New-SIInstallResult -State 'warning' -Message ('The first run could not be started now; the daily pipeline runs it ({0}).' -f $flowJob) `
                -Action ([ordered]@{ text = ('To start it now, run the install command again (it starts the first run), or in the Azure portal: Container Apps jobs > {0} (resource group {1}) > Run now with SI_FLOW_FORCE = 1. Or wait for the daily run.' -f $flowJob, $rg); command = $ctx.ResumeCommand }))
        }
        # An install without the flow job (schedules mode): start the first collector; the others follow on their schedules.
        $firstEngine = $(if (@($ctx.Engines) -contains 'privilege-tier-classifier') { 'privilege-tier-classifier' } else { 'endpoint' })
        # an engine that runs in parts (#475) is started by its producer
        $jobsNow = @(Get-SIInstallJobNames -Ctx $ctx -ResourceGroup $rg)
        $job = (Get-SIInstallEngineJobs -Engine $firstEngine -Have @($jobsNow)).Start
        $r = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Start-SIContainerAppJob' -Arguments ([ordered]@{ ResourceGroupName = $rg; Name = $job })
        if (-not $r.Ok) {
            return (New-SIInstallResult -State 'warning' -Message ('The first run could not be started now; the daily schedule ({0:00}:00 UTC) runs it.' -f $hour) `
                -Action ([ordered]@{ text = ('To start it now, run the install command again (it starts the first run), or in the Azure portal: Container Apps jobs > {0} (resource group {1}) > Run now.' -f $job, $rg); command = $ctx.ResumeCommand }))
        }
        $ctx.Facts['firstRunStarted'] = $job
        New-SIInstallResult -Message ('The first run started ({0}); the other engines follow on the daily schedule.' -f $job)
    }

    $t['health-check'] = {
        param($ctx)
        # THE END-OF-INSTALL CHECK (every install with the database, Get-SIInstallEndCheck): what the steps reported is read back from Azure once more.
        # Something that is not there is said here, and the step that makes it is run again by the next run of the
        # install command -- a finished step is otherwise skipped for good.
        $found = @()
        if (($ctx.Data -or $ctx.Pro) -and (Get-Command -Name Get-SIInstallEndCheck -ErrorAction SilentlyContinue)) { $found = @(Get-SIInstallEndCheck -Ctx $ctx | Where-Object { $_ }) }
        # what gave no answer: not missing, and not fine either -- said below
        $unread = @(); try { $unread = @($ctx.Facts['endCheckNotRead'] | Where-Object { $_ }) } catch { }
        if ($found.Count) {
            $redo = New-Object System.Collections.Generic.List[string]
            $texts = New-Object System.Collections.Generic.List[string]
            foreach ($f in $found) {
                $parts = ([string]$f) -split '\|', 2
                $texts.Add($(if ($parts.Count -gt 1) { $parts[1] } else { $parts[0] }))
                if ($parts.Count -gt 1 -and $parts[0]) {
                    if (-not $redo.Contains($parts[0])) { $redo.Add($parts[0]) }
                    # a database that is made again needs its tables, templates and settings again
                    if ($parts[0] -eq 'pro-sql' -and $parts[1] -like 'the database *' -and $parts[1] -notlike 'the database server *') { foreach ($x in 'pro-schema', 'pro-templates', 'pro-settings') { if (-not $redo.Contains($x)) { $redo.Add($x) } } }
                }
            }
            $ctx.State['completed'] = @(@($ctx.State['completed']) | Where-Object { $redo -notcontains $_ })
            return (New-SIInstallResult -State 'warning' -Message ('The check at the end found {0} thing(s) that are not as the steps reported: {1}.{2}' -f $texts.Count, ($texts.ToArray() -join '; '), $(if ($unread.Count) { ' Not checked, because it could not be read: {0}.' -f ($unread -join '; ') } else { '' })) `
                -Action ([ordered]@{ text = 'Run the install command again: it runs the steps that make them again, and this check again.'; command = $ctx.ResumeCommand }) `
                -Detail ([ordered]@{ notInPlace = $texts.ToArray(); stepsToRunAgain = $redo.ToArray() }))
        }
        $p = $ctx.State['pending']
        $keys = @($p.Keys | Where-Object { $_ -ne 'health-check' })
        if ($keys.Count) {
            $titles = @($keys | ForEach-Object { $script:SIInstallStepTitles[$_] })
            $cmds = @($keys | ForEach-Object { [string](Get-SIInstallProp $p[$_] 'command') } | Where-Object { $_ })
            return (New-SIInstallResult -State 'warning' -Message ('Installed. Waiting for {0} item(s): {1}.' -f $keys.Count, ($titles -join '; ')) `
                -Action ([ordered]@{ text = 'The commands for the right people (also shown at each step above):'; command = ($cmds -join "`n") }) `
                -Detail ([ordered]@{ waitingFor = $keys }))
        }
        # #1095: a private install WITH the return-route answers: the route table is attached to the apps subnet and sends
        # every range to the firewall -- read back here; not in place = a warning naming the fix (never a failure)
        if ([bool]$ctx.Values['privateNetwork'] -and "$($ctx.Values['returnRouteRanges'])".Trim() -and "$($ctx.Values['returnRouteNextHop'])".Trim()) {
            $rgId = '/subscriptions/{0}/resourceGroups/{1}' -f [string]$ctx.Values['subscriptionId'], $ctx.Names.ResourceGroup
            $rc = Invoke-SIInstallArmTry -Ctx $ctx -Command 'Get-SIPrivateNetworkReturnRouteCheck' -Arguments ([ordered]@{ Target = (Get-SIInstallPrivateNetworkTarget -Values $ctx.Values -ResourceGroupId $rgId) })
            if ($rc.Ok -and $rc.Value -and [bool]$rc.Value.Checked -and -not [bool]$rc.Value.Ok) {
                return (New-SIInstallResult -State 'warning' -Message ('Installed, but the return route is not in place: {0}.' -f [string]$rc.Value.Line) `
                    -Action ([ordered]@{ text = 'The fix (then run the install command again):'; command = [string]$rc.Value.Fix }) -Detail ([ordered]@{ returnRoute = [string]$rc.Value.Line }))
            }
        }
        # the Invardia Support app's database access: what the check above read back, or why it could not be checked
        $supNote = ''; try { $supNote = ([string]$ctx.Facts['supportAppDatabaseNote']).Trim() } catch { }
        if ($unread.Count) {
            return (New-SIInstallResult -State 'warning' -Message (('The install is done, but not everything could be checked at the end. Not checked, because it could not be read: {0}. Nothing was found missing in what could be read.' -f ($unread -join '; ')) + $(if ($supNote) { ' ' + $supNote } else { '' })) `
                -Action ([ordered]@{ text = 'Run the install command again: it does this check again and makes nothing twice.'; command = $ctx.ResumeCommand }) -Detail ([ordered]@{ notRead = $unread }))
        }
        # support is still an administrator of the database: never "in place" (it is not the install's to take away)
        $supAdmin = $false; try { $supAdmin = [bool]$ctx.Facts['supportAppStillAdmin'] } catch { }
        if ($supAdmin) { return (New-SIInstallResult -State 'warning' -Message ('The install is done, with one thing left for Invardia support. ' + $supNote)) }
        # the customer chose no support, and support's user is still in a database: said, never "in place"
        $supThere = $false; try { $supThere = [bool]$ctx.Facts['supportAppStillThere'] } catch { }
        if ($supThere) { return (New-SIInstallResult -State 'warning' -Message ('The install is done, with one thing to know. ' + $supNote)) }
        if ($supNote -like '*could not be checked*') { return (New-SIInstallResult -Message ('Everything that could be checked is in place. ' + $supNote)) }
        New-SIInstallResult -Message ('Everything is in place.' + $(if ($supNote) { ' ' + $supNote } else { '' }))
    }
    $t
}

function Get-SIInstallOutputs {
    <# PURE apart from reading $ctx. The completed event's outputs (the support environment's fields). #>
    param([Parameter(Mandatory)]$Ctx)
    $v = $Ctx.Values; $n = $Ctx.Names; $f = $Ctx.Facts
    $portal = if ($f['portalUrl']) { [string]$f['portalUrl'] } else {
        'https://portal.azure.com/#@{0}/resource/subscriptions/{1}/resourceGroups/{2}/overview' -f $v['tenantId'], $v['subscriptionId'], $n.ResourceGroup
    }
    [ordered]@{
        subscriptionId          = [string]$v['subscriptionId']
        resourceGroup           = $n.ResourceGroup
        keyVaultId              = [string]$f['keyVaultId']
        logAnalyticsWorkspaceId = [string]$f['workspaceResourceId']
        securityWorkspaceId     = [string]$v['securityWorkspaceId']
        sqlServerId             = [string]$f['sqlServerId']
        hosting                 = 'container'
        runtimeIdentity         = 'mi-container'
        runtimeIdentityClientId = [string]$f['identityClientId']
        version                 = $Ctx.Version
        portalUrl               = $portal
    }
}

# ---------------------------------------------------------------------------------------------------------------
# The whole install
# ---------------------------------------------------------------------------------------------------------------
# The machine- and session-level state a guided install must never take a value from: the internal AutomateIT platform's
# public globals, and SecurityInsight settings left in the session by an earlier run (live 2026-10-06 on the development machine). The
# setup sign-in's own state (SI_AzRestState, SI_TokenProvider, ...) is kept: the install reuses its own sign-in. What SI_AzRestState
# held before is put back when the install ends (Invoke-SIGuidedInstall), so the session's own scripts sign in as they did.
$script:SIInstallIsolatedGlobalPatterns = @('SI_*', 'AutomationFramework', 'Context', 'AzureTenantId', 'HighPriv_*', 'KV_HighPriv_*', 'Spn*', 'OpenAI_*', 'SHODAN_*',
    'UseManagedIdentity')   # the older name of SI_UseManagedIdentity (Resolve-SIAzRestAuth): with it the machine would be the one who installs
$script:SIInstallKeptGlobals = @('SI_AzRestState', 'SI_TokenProvider', 'SI_LogIngestRunCache', 'SI_AzureAccess_Engine', 'SI_LogIngest_Engine', 'SI_PlatformConnectFile', 'SI_PlatformConfigOff',
    # #427: the session's telemetry switch is honoured by the install's failure reports
    'SI_Telemetry_Enabled')
# framework INSTALL-HANDOFF (3.1.91 review N1 / M2; owner rule 2026-11-03 kept): ONLY while the session's sign-in is a
# HAND-OVER (Method 'Handoff' -- the launcher signed in from SI_HANDOFF_TOKENS) is it the installer's sign-in: the sign-in
# state (its tokens, any fallback refresh token), the held hand-over and its Support app id are then the SAME objects in the
# installer, never set aside and put back, so the installer uses them and its clear on return sticks. A person's OWN sign-in
# left by an earlier run is set aside as before (2026-11-03: never reused -- the person signs in again).
$script:SIInstallHandoffGlobals = @('SI_SetupSignInState', 'SI_SetupHandoff', 'SI_SetupHandoffSupportAppId', 'SI_SetupHandoffExpired', 'SI_SetupSignInSummary')

function Test-SIInstallHandoffSignIn {
    <# Is this session's sign-in a hand-over (the launcher's, from SI_HANDOFF_TOKENS)? Reads the state as it is. #>
    $sst = Get-Variable -Scope Global -Name SI_SetupSignInState -ValueOnly -ErrorAction Ignore
    [bool]($sst -is [hashtable] -and $sst['Session'] -is [hashtable] -and [string]$sst['Session']['Method'] -eq 'Handoff')
}

# The launcher (the two install lines) starts this installer in the same process and says so in memory just before it
# ($global:SI_SetupLauncherRun = @{ TenantId; StatePathGiven }): the ready lines then name the launcher, the file the person
# has, not this one (Get-SIInstallResumeCommand). Good for one run.
$script:SIInstallLauncherRun = $null

function Get-SIInstallSignInAgainText {
    <#
        3.1.123: why the browser opens again although the launcher signed the person in: said right before that sign-in. '' when
        no launcher started this run, and when no browser opens (a hand-over, Azure Cloud Shell, an Invardia Support session).
    #>
    if (-not $script:SIInstallLauncherRun) { return '' }
    if ("$([Environment]::GetEnvironmentVariable('SI_HANDOFF_TOKENS'))".Trim() -or (Test-SIInstallHandoffSignIn)) { return '' }
    $sup = Get-Variable -Scope Global -Name InvardiaSupportState -ValueOnly -ErrorAction Ignore
    if ($sup -is [hashtable] -and "$($sup['TenantId'])".Trim()) { return '' }
    if ((Get-Command -Name Test-SICloudShell -ErrorAction Ignore) -and (Test-SICloudShell)) { return '' }
    'Sign in again: your browser opens once more. The installer always signs you in itself and never uses a sign-in that is already in this PowerShell window, so it is certain who installs.'
}

function Get-SIInstallIsolatedGlobalNames {
    <# The names of the session's globals the guided install sets aside for its run (the hand-over's kept while it is one). #>
    $keep = @($script:SIInstallKeptGlobals) + $(if (Test-SIInstallHandoffSignIn) { @($script:SIInstallHandoffGlobals) } else { @() })
    @(Get-Variable -Scope Global | Where-Object {
        $n = $_.Name
        ($keep -notcontains $n) -and @($script:SIInstallIsolatedGlobalPatterns | Where-Object { $n -like $_ }).Count
    } | ForEach-Object { $_.Name })
}

function Invoke-SIGuidedInstall {
    <#
        Returns the exit code: 0 ok (warnings included), 1 a step failed, 2 preflight failed, 3 bad config.

        ISOLATED from the machine (live 2026-10-06, run on the development machine): the install uses ONLY its own answers and its own config
        file. For its run the internal AutomateIT platform configuration (bootstrap\platform-config.json) is not discovered
        ($global:SI_PlatformConfigOff, DATA-SI3-043: a flag of this process, never an environment value), and the session's platform globals and SecurityInsight settings are set aside; both are
        put back when the install ends.
    #>
    param(
        [Parameter(Mandatory)][string]$SIRoot,
        [Parameter(Mandatory)][string]$ConfigPath,
        [string]$LicencePath,
        [scriptblock]$Reporter,
        [switch]$PreflightOnly,
        [switch]$Resume,
        [string]$StatePath,
        [System.Collections.IDictionary]$Seams,
        [string]$SIConfigPath,
        # the install key of a bundle file merged with parameters (Resolve-SIInstallDirectConfig): in memory only, never on disk
        [AllowEmptyString()][string]$InstallKey,
        # framework INSTALL-1: the installer file's edition stamp ('pro' = the copy from invardia.com)
        [AllowEmptyString()][string]$Edition
    )
    $prevPlatformOff = Get-Variable -Name SI_PlatformConfigOff -Scope Global -ValueOnly -ErrorAction Ignore
    $saved = @{}
    $lm = Get-Variable -Scope Global -Name SI_SetupLauncherRun -ValueOnly -ErrorAction Ignore
    $script:SIInstallLauncherRun = if ($lm -is [hashtable]) { @{ StatePathGiven = [bool]$lm['StatePathGiven']; Rollback = [bool]$lm['Rollback']; RollbackSaid = $lm.ContainsKey('Rollback') } } else { $null }   # started by the launcher: its own file is the one to run again
    Remove-Variable -Scope Global -Name SI_SetupLauncherRun -ErrorAction SilentlyContinue
    foreach ($n in @(Get-SIInstallIsolatedGlobalNames)) {
        $saved[$n] = Get-Variable -Name $n -Scope Global -ValueOnly
        Remove-Variable -Name $n -Scope Global -Force -ErrorAction SilentlyContinue
    }
    # who the session's own scripts work as, and in which subscription: a copy, the install changes this same object. A hand-over
    # is the installer's own sign-in: it ends with the install and is never put back.
    $azWas = Get-Variable -Name SI_AzRestState -Scope Global -ValueOnly -ErrorAction Ignore
    $azWas = if ($azWas -is [hashtable]) { $azWas.Clone() } else { $null }
    if ($azWas -and $azWas['Cache'] -is [hashtable]) { $azWas['Cache'] = $azWas['Cache'].Clone() }
    $azHandoff = Test-SIInstallHandoffSignIn
    $global:SI_PlatformConfigOff = $true
    try {
        # #564 (Invardia, customer I 2026-10-10): the WHOLE run is wrapped -- a terminating error outside a step (after the last
        # step's event: saving the state, the outputs, the final event) still posts a 'failed' event with its error lines,
        # so the status page never shows a run that silently stopped.
        try { $code = Invoke-SIGuidedInstallRun @PSBoundParameters }
        catch {
            $code = 1
            $errRecord = $_
            $c = Get-Variable -Scope Global -Name SI_InstallActiveContext -ValueOnly -ErrorAction Ignore
            if ($c -is [System.Collections.IDictionary] -and $c['Seams']) {
                $lines = @(Get-SIInstallErrorText -Record $errRecord -Context 'installer')
                $sid = 'installer'
                try {
                    $null = Send-SIInstallEvent -Ctx $c -StepId $sid -State 'failed' -Message ('The installer stopped: {0}' -f $errRecord.Exception.Message) `
                        -Action ([ordered]@{ text = 'Run the install command again: it continues where it stopped.'; command = [string]$c['ResumeCommand'] }) -Detail ([ordered]@{ error = $lines; step = [string]$c['CurrentStepId'] })
                } catch { }
                Write-SIInstallErrorDetail -Ctx $c -Record $errRecord -Context $sid
                $null = Send-SIInstallFailureTelemetry -Ctx $c -StepId $sid -Message $errRecord.Exception.Message
                try { Save-SIInstallState -Ctx $c } catch { }
            } else { Write-Host ('The installer stopped: {0}' -f $errRecord.Exception.Message) -ForegroundColor Red }
        }
        # #427: a configuration the install refused (exit 3) is reported too -- anonymously: it never got as far as a key or tenant
        if ($code -eq 3) { $null = Send-SIInstallFailureTelemetry -Ctx @{ Seams = $Seams; Pro = $false; Values = [ordered]@{}; InstallKey = '' } -StepId 'config' -Message 'the install configuration (config.json, the parameter file or the licence file) was refused' }
        $code
    } finally {
        # setup's mark on the updater job, on every way out -- before the sign-in it needs is ended
        if (Get-Command -Name Exit-SIDeployMark -ErrorAction SilentlyContinue) { Exit-SIDeployMark }
        # framework INSTALL-HANDOFF (review M1): the hand-over is dropped when the installer returns -- never kept in the shell
        # (a sign-in made FROM the hand-over holds its tokens too: that sign-in is ended with it; any other sign-in is kept)
        try {
            # (the state read as it is -- Get-SISignInState would MAKE an empty one when there is none)
            $sst = Get-Variable -Scope Global -Name SI_SetupSignInState -ValueOnly -ErrorAction Ignore
            if ($sst -is [hashtable] -and (Get-Command -Name Disconnect-SISetupAzure -ErrorAction SilentlyContinue)) {
                $hs = $sst['Session']
                if ($hs -is [hashtable] -and [string]$hs.Method -eq 'Handoff') { Disconnect-SISetupAzure; Remove-Variable -Scope Global -Name SI_SetupSignInState -ErrorAction SilentlyContinue }
            }
        } catch { }
        if (Get-Command -Name Clear-SISetupHandoff -ErrorAction SilentlyContinue) { Clear-SISetupHandoff }
        if (-not $azHandoff) { if ($azWas) { $global:SI_AzRestState = $azWas } else { Remove-Variable -Name SI_AzRestState -Scope Global -ErrorAction SilentlyContinue } }
        if ($null -eq $prevPlatformOff) { Remove-Variable -Name SI_PlatformConfigOff -Scope Global -ErrorAction SilentlyContinue } else { $global:SI_PlatformConfigOff = $prevPlatformOff }
        $script:SIInstallLauncherRun = $null
        foreach ($n in @(Get-SIInstallIsolatedGlobalNames)) { Remove-Variable -Name $n -Scope Global -Force -ErrorAction SilentlyContinue }
        foreach ($n in $saved.Keys) { Set-Variable -Name $n -Scope Global -Value $saved[$n] -Force }
    }
}

function Get-SIInstallPortalText {
    <#
        PURE apart from reading $Ctx. #564 (owner, 2026-10-10: a customer has no az CLI any more): what a person does by hand
        is said as an AZURE PORTAL path (or "run the install command again") -- never an az command. One place for the
        texts the steps hand over, so none drifts back to az.
          CreateResourceGroup  an Owner creates the resource group and gives the installer access to it
          GrantRgAccess        an Owner gives the installer -Roles on the resource group
          RegisterProviders    a Contributor / Owner registers -Names on the subscription
          PurgeKeyVault        the deleted Key Vault -Names[0] is purged (or another resource group name chosen)
    #>
    param([Parameter(Mandatory)][ValidateSet('CreateResourceGroup', 'GrantRgAccess', 'RegisterProviders', 'PurgeKeyVault')][string]$Kind,
          [Parameter(Mandatory)]$Ctx, [string[]]$Names = @(), [string[]]$Roles = @())
    $v = $Ctx.Values; $n = $Ctx.Names
    $sub = [string]$v['subscriptionId']; $rg = [string]$n.ResourceGroup; $loc = [string]$v['location']
    $who = [string]$Ctx.Facts['userPrincipalName']; if (-not $who) { $who = [string]$Ctx.Facts['userObjectId'] }; if (-not $who) { $who = 'the person installing' }
    switch ($Kind) {
        'CreateResourceGroup' {
            "Ask an Owner of subscription $sub to create resource group $rg in $loc (Azure portal: Resource groups > Create) and to give $who Contributor and Role Based Access Control Administrator on it (the resource group > Access control (IAM) > Add > Add role assignment), then run the install command again:"
        }
        'GrantRgAccess' {
            $r = if ($Roles.Count) { $Roles -join ' and ' } else { 'Contributor and Role Based Access Control Administrator' }
            "Ask an Owner of subscription $sub (or of resource group $rg) to give $who $r on resource group $rg (Azure portal: the resource group > Access control (IAM) > Add > Add role assignment), then run the install command again:"
        }
        'RegisterProviders' {
            # every one in ONE other subscription: that subscription is the one to ask; else each names its own
            $subs = @($Names | Where-Object { $_ } | ForEach-Object { if ($_ -match '@(.+)$') { $Matches[1] } else { $sub } } | Select-Object -Unique)
            $what = if ($subs.Count -eq 1) { $sub = $subs[0]; @($Names | Where-Object { $_ } | ForEach-Object { $_ -replace '@.*$', '' }) -join ', ' } else { Format-SIInstallProviders $Names }
            "Ask a Contributor or Owner of subscription $sub to register $what (Azure portal: Subscriptions > the subscription > Settings > Resource providers > select each > Register), then run the install command again:"
        }
        'PurgeKeyVault' {
            $kv = @($Names | Where-Object { $_ }) | Select-Object -First 1
            "Purge the deleted Key Vault $kv if it is yours (Azure portal: Key vaults > Manage deleted vaults > subscription $sub > $kv > Purge), or choose another resource group name in the wizard -- the other names follow it. Then run the install command again:"
        }
    }
}

# INSTALL-PROVIDERS-1: a provider the install needs is an item: 'Microsoft.App' in the install's own subscription, or
# 'Microsoft.Network@<subscription id>' in another one (its network, its central DNS zones, its hub)
function Get-SIInstallProviderArguments {
    <# PURE. The item as the arguments of Get- / Register-SIResourceProvider. #>
    param([Parameter(Mandatory)][string]$Item)
    $p = $Item -split '@', 2
    $a = [ordered]@{ ProviderNamespace = $p[0] }
    if ($p.Count -gt 1) { $a['SubscriptionId'] = $p[1] }
    $a
}
function Format-SIInstallProviders {
    <# PURE. The items for a person: 'Microsoft.App, Microsoft.Network in subscription <id>'. #>
    param([string[]]$Items = @())
    @($Items | Where-Object { $_ } | ForEach-Object { $_ -replace '@', ' in subscription ' }) -join ', '
}
function Get-SIInstallProviderState {
    <# The item's registrationState as Azure reports it; '' = not readable. Never throws. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Item)
    $a = Get-SIInstallProviderArguments -Item $Item; $a['ErrorAction'] = 'SilentlyContinue'
    try { [string]@(@(Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIResourceProvider' -Arguments $a) | Where-Object { $_ } | ForEach-Object { [string](Get-SIInstallProp $_ 'RegistrationState') })[0] } catch { '' }
}

function Wait-SIInstallProviderRegistration {
    <#
        #564: waits until every one of -ProviderNamespace (items, above) reads Registered (through the Az seam; -Ctx.Seams.Sleep
        between polls), at most -TimeoutSec: 2 minutes (INSTALL-PROVIDERS-1 v2). Returns the ones still not Registered,
        @{ Item; State } with the state last read -- the caller decides; never throws.
    #>
    param([Parameter(Mandatory)]$Ctx, [string[]]$ProviderNamespace = @(), [int]$TimeoutSec = 120, [int]$PollSec = 10)
    $open = @($ProviderNamespace | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Item = $_; State = '' } })
    $polls = [Math]::Max(1, [int][Math]::Ceiling($TimeoutSec / [Math]::Max(1, $PollSec)) + 1)
    for ($i = 0; $i -lt $polls -and $open.Count; $i++) {
        foreach ($o in $open) { $o.State = Get-SIInstallProviderState -Ctx $Ctx -Item $o.Item }
        $open = @($open | Where-Object { $_.State -ne 'Registered' })
        if ($open.Count -and $i -lt $polls - 1) {
            $names = Format-SIInstallProviders @($open | ForEach-Object Item)
            if ($i -eq 0) { Send-SIInstallProgress -Ctx $Ctx -Message ('waiting for Azure to finish registering {0} (this usually takes a few minutes)' -f $names) }
            # #876: and again about once a minute, with what is still being registered and for how long
            elseif ((($i * $PollSec) % 60) -lt $PollSec) { Send-SIInstallProgress -Ctx $Ctx -Message ('still waiting for Azure to finish registering {0} -- {1} min so far' -f $names, [int][Math]::Floor($i * $PollSec / 60)) }
            try { & $Ctx.Seams.Sleep $PollSec } catch { }
        }
    }
    $open   # unrolled: callers take @( ... )
}

$script:SIInstallSupportSetupRoles = @('AppRoleAssignment.ReadWrite.All', 'Application.ReadWrite.All')

function Get-SIInstallNoExchangeText {
    <# PURE. #876: the one line said when the tenant has no Exchange Online (information, not a warning). #>
    'Mail is not set up: this tenant has no Exchange Online, so there is no shared mailbox to send from -- set mail up later in Get Started (an SMTP relay works without Exchange Online).'
}

function Test-SIInstallExchangeOnlineSkus {
    <#
        PURE. #876: does a tenant with these subscribed SKUs (Graph /subscribedSkus -> value) have Exchange Online? Yes when
        an ENABLED (or warned) subscription carries an Exchange Online mailbox plan that is provisioned: a service plan named
        EXCHANGE_S_* -- except EXCHANGE_S_FOUNDATION, which every Entra ID licence carries and which gives no mailbox (seen
        on a bare trial tenant: Entra ID P2 alone). Returns $true / $false.
    #>
    param([AllowNull()][object[]]$Skus)
    foreach ($s in @($Skus | Where-Object { $_ })) {
        if ([string](Get-SIInstallProp $s 'capabilityStatus') -notin 'Enabled', 'Warning') { continue }
        foreach ($p in @(Get-SIInstallProp $s 'servicePlans')) {
            $n = [string](Get-SIInstallProp $p 'servicePlanName')
            if ($n -notmatch '^EXCHANGE_S_' -or $n -eq 'EXCHANGE_S_FOUNDATION') { continue }
            if ([string](Get-SIInstallProp $p 'provisioningStatus') -in 'Success', 'PendingProvisioning', 'PendingActivation') { return $true }
        }
    }
    $false
}

function Get-SIInstallExchangeOnline {
    <# #876: $true / $false = the tenant has / has no Exchange Online (Graph subscribedSkus, read with the install's own
       sign-in: Directory.Read.All or Organization.Read.All); $null = it could not be read (then the mail step behaves as
       before). Never throws. #>
    param([Parameter(Mandatory)]$Ctx)
    try {
        $r = Invoke-SIInstallGraph -Ctx $Ctx -Uri 'https://graph.microsoft.com/v1.0/subscribedSkus?$select=skuPartNumber,capabilityStatus,servicePlans'
        if ($null -eq $r) { return $null }
        $hasValue = if ($r -is [System.Collections.IDictionary]) { $r.Contains('value') } else { [bool]$r.PSObject.Properties['value'] }
        if (-not $hasValue) { return $null }
        return (Test-SIInstallExchangeOnlineSkus -Skus @(Get-SIInstallProp $r 'value'))
    } catch { return $null }
}

# ---------------------------------------------------------------------------------------------------------------
# #876: THE REGION AND THE QUOTA, asked of Azure before anything is created
# ---------------------------------------------------------------------------------------------------------------
function ConvertTo-SIInstallRegionKey {
    <# PURE. 'West Europe' / 'westeurope' / ' WestEurope ' -> 'westeurope'. #>
    param([AllowNull()][string]$Name)
    ("$Name" -replace '\s', '').ToLowerInvariant()
}

function Get-SIInstallRegionNeeds {
    <# PURE apart from reading $Ctx. #876: every resource type the install creates, with its label and the region it goes
       to (the Pro database goes to sqlLocation, everything else to location). #>
    param([Parameter(Mandatory)]$Ctx)
    $v = $Ctx.Values
    $loc = ConvertTo-SIInstallRegionKey ([string]$v['location'])
    $sqlLoc = ConvertTo-SIInstallRegionKey $(if ([string]$v['sqlLocation']) { [string]$v['sqlLocation'] } else { [string]$v['location'] })
    $n = @()
    if ([string]$v['workspaceMode'] -ne 'existing') { $n += [pscustomobject]@{ Namespace = 'Microsoft.OperationalInsights'; Type = 'workspaces'; Label = 'the Log Analytics workspace'; Location = $loc } }
    $n += [pscustomobject]@{ Namespace = 'Microsoft.Insights'; Type = 'dataCollectionEndpoints'; Label = 'the data collection endpoint'; Location = $loc }
    $n += [pscustomobject]@{ Namespace = 'Microsoft.Storage'; Type = 'storageAccounts'; Label = 'the storage account'; Location = $loc }
    $n += [pscustomobject]@{ Namespace = 'Microsoft.KeyVault'; Type = 'vaults'; Label = 'the Key Vault'; Location = $loc }
    $n += [pscustomobject]@{ Namespace = 'Microsoft.ContainerRegistry'; Type = 'registries'; Label = 'the container registry'; Location = $loc }
    $n += [pscustomobject]@{ Namespace = 'Microsoft.App'; Type = 'managedEnvironments'; Label = 'the Container Apps environment'; Location = $loc }
    $n += [pscustomobject]@{ Namespace = 'Microsoft.App'; Type = 'jobs'; Label = 'the Container Apps jobs'; Location = $loc }
    $n += [pscustomobject]@{ Namespace = 'Microsoft.ManagedIdentity'; Type = 'userAssignedIdentities'; Label = 'the managed identity'; Location = $loc }
    if ($Ctx.Data -or $Ctx.Pro) {
        $n += [pscustomobject]@{ Namespace = 'Microsoft.Sql'; Type = 'servers'; Label = 'the database server'; Location = $sqlLoc }
        $n += [pscustomobject]@{ Namespace = 'Microsoft.Sql'; Type = 'servers/databases'; Label = 'the database'; Location = $sqlLoc }
        if ([bool]$v['webApp']) { $n += [pscustomobject]@{ Namespace = 'Microsoft.App'; Type = 'containerApps'; Label = 'the web app'; Location = $loc } }
    }
    $n
}

function Test-SIInstallRegionOffer {
    <#
        PURE. #876: what Azure's own metadata says about -Needs. -Providers: namespace -> the provider document (GET
        /subscriptions/<id>/providers/<ns>: resourceTypes[].locations, display names). -StorageSkus: Microsoft.Storage/skus
        value (a 'Location' restriction NotAvailableForSubscription refuses the storage account there). -SubscriptionRegions:
        the regions the subscription may use (GET /subscriptions/<id>/locations: name, metadata.geographyGroup).
        Returns @{ Refused = @( @{ Label; Location } ); Unknown = @(<label>); Alternatives = @(<region>) }.
        A type whose metadata is missing is UNKNOWN (checked when it is created), never refused. Alternatives: the regions
        that accept every needed type, the same geography first, at most six.
    #>
    param([Parameter(Mandatory)][object[]]$Needs, [hashtable]$Providers = @{}, [object[]]$StorageSkus = @(), [object[]]$SubscriptionRegions = @())
    $refused = @(); $unknown = @(); $typeRegions = @{}
    $storageBlocked = @{}
    foreach ($s in @($StorageSkus | Where-Object { $_ })) {
        if ([string](Get-SIInstallProp $s 'kind') -ne 'StorageV2') { continue }
        foreach ($r in @(Get-SIInstallProp $s 'restrictions')) {
            if ([string](Get-SIInstallProp $r 'type') -ne 'Location' -or [string](Get-SIInstallProp $r 'reasonCode') -ne 'NotAvailableForSubscription') { continue }
            foreach ($l in @(Get-SIInstallProp $r 'values')) { $storageBlocked[(ConvertTo-SIInstallRegionKey $l)] = $true }
        }
    }
    $subRegions = @{}
    foreach ($r in @($SubscriptionRegions | Where-Object { $_ })) { $subRegions[(ConvertTo-SIInstallRegionKey ([string](Get-SIInstallProp $r 'name')))] = [string](Get-SIInstallProp (Get-SIInstallProp $r 'metadata') 'geographyGroup') }
    foreach ($nd in $Needs) {
        $doc = $Providers[$nd.Namespace]
        $rt = @(@(Get-SIInstallProp $doc 'resourceTypes') | Where-Object { $_ -and [string](Get-SIInstallProp $_ 'resourceType') -eq $nd.Type }) | Select-Object -First 1
        $locs = @(@(Get-SIInstallProp $rt 'locations') | Where-Object { "$_".Trim() } | ForEach-Object { ConvertTo-SIInstallRegionKey $_ })
        if (-not $locs.Count) { $unknown += $nd.Label; continue }
        $typeRegions[$nd.Namespace + '/' + $nd.Type] = $locs
        $no = ($locs -notcontains $nd.Location) -or ($subRegions.Count -and -not $subRegions.ContainsKey($nd.Location)) -or ($nd.Type -eq 'storageAccounts' -and $storageBlocked.ContainsKey($nd.Location))
        if ($no) { $refused += [pscustomobject]@{ Label = $nd.Label; Location = $nd.Location } }
    }
    $alt = @()
    if ($refused.Count -and $typeRegions.Count) {
        $cand = $null
        foreach ($k in $typeRegions.Keys) { $cand = if ($null -eq $cand) { @($typeRegions[$k]) } else { @($cand | Where-Object { $typeRegions[$k] -contains $_ }) } }
        $cand = @($cand | Where-Object { -not $storageBlocked.ContainsKey($_) -and (-not $subRegions.Count -or $subRegions.ContainsKey($_)) } | Select-Object -Unique)
        $geo = ''; $first = @($refused)[0].Location; if ($subRegions.ContainsKey($first)) { $geo = $subRegions[$first] }
        $same = @($cand | Where-Object { $geo -and $subRegions[$_] -eq $geo } | Sort-Object)
        $alt = @(@($same) + @($cand | Where-Object { $same -notcontains $_ } | Sort-Object) | Select-Object -First 6)
    }
    @{ Refused = $refused; Unknown = $unknown; Alternatives = $alt }
}

function Get-SIInstallRegionProbeResources {
    <#
        PURE. Installer rule 9: ONE minimal resource per Azure service the install creates in -Needs (Get-SIInstallRegionNeeds),
        each in -Region, for an ARM deployment VALIDATE -- Azure answers RequestDisallowedByAzure there, per resource, when the
        region takes no new resources of that kind in this subscription; validate creates nothing. Names are the install's
        planned names (preflight-names checked them). The database server needs an administrator: -AdminObjectId (the signed-in
        account); without one it is left out (checked when created). Types of a service already probed (the jobs and the web
        app = Container Apps, the database = the database server) are not repeated.
        Returns @{ Resources = @(<template resource>); Covered = @(<label>); Left = @(<label>) }.
    #>
    param([Parameter(Mandatory)][object[]]$Needs, [Parameter(Mandatory)]$Names, [Parameter(Mandatory)][string]$Region, [string]$TenantId = '',
          [string]$AdminObjectId = '', [string]$AdminType = 'User', [bool]$PrivateNetwork = $false)
    # The probe resources carry the REAL resources' settings (installer rule 9, 2026-11-03: a customer's Azure Policy
    # refused another product's BARE storage probe for TLS -- a policy refusal for nothing). Each body below matches
    # what the install creates: storage = Get-SIStorageAccountCreateProperties, the vault = New-SIKeyVault, the database
    # server = the install's, the registry = no admin user; a private install closes the public endpoints as it will.
    $off = $(if ($PrivateNetwork) { 'Disabled' } else { 'Enabled' })
    $stProps = [ordered]@{ supportsHttpsTrafficOnly = $true; allowBlobPublicAccess = $false; allowSharedKeyAccess = $false
        defaultToOAuthAuthentication = $true; minimumTlsVersion = 'TLS1_2' }
    if (Get-Command Get-SIStorageAccountCreateProperties -ErrorAction SilentlyContinue) {
        $stProps = [ordered]@{}; $sp = Get-SIStorageAccountCreateProperties; foreach ($k in @($sp.Keys | Sort-Object)) { $stProps[$k] = $sp[$k] }
    }
    if ($PrivateNetwork) { $stProps['publicNetworkAccess'] = 'Disabled' }
    $res = @(); $covered = @(); $left = @()
    foreach ($nd in $Needs) {
        $t = '{0}/{1}' -f $nd.Namespace, $nd.Type
        $r = switch ($t) {
            'Microsoft.OperationalInsights/workspaces' { [ordered]@{ type = $t; apiVersion = '2022-10-01'; name = [string]$Names.Workspace; location = $Region; properties = [ordered]@{ sku = [ordered]@{ name = 'PerGB2018' } } } }
            'Microsoft.Insights/dataCollectionEndpoints' { [ordered]@{ type = $t; apiVersion = '2022-06-01'; name = [string]$Names.Dce; location = $Region; properties = [ordered]@{} } }
            'Microsoft.Storage/storageAccounts' { [ordered]@{ type = $t; apiVersion = '2023-01-01'; name = [string]$Names.StorageAccount; location = $Region; kind = 'StorageV2'; sku = [ordered]@{ name = 'Standard_LRS' }; properties = $stProps } }
            'Microsoft.KeyVault/vaults' {
                if (-not $TenantId) { $null } else {
                    $kvProps = [ordered]@{ tenantId = $TenantId; sku = [ordered]@{ family = 'A'; name = 'standard' }; enableRbacAuthorization = $true; accessPolicies = @()
                        enableSoftDelete = $true; softDeleteRetentionInDays = 90; enablePurgeProtection = $true }
                    if ($PrivateNetwork) { $kvProps['publicNetworkAccess'] = 'Disabled'; $kvProps['networkAcls'] = [ordered]@{ defaultAction = 'Deny'; bypass = 'AzureServices'; ipRules = @(); virtualNetworkRules = @() } }
                    [ordered]@{ type = $t; apiVersion = '2023-07-01'; name = [string]$Names.KeyVault; location = $Region; properties = $kvProps }
                }
            }
            # rule 11b: a private install's registry is created Premium, public access Disabled, trusted services allowed
            'Microsoft.ContainerRegistry/registries' {
                if ($PrivateNetwork) { [ordered]@{ type = $t; apiVersion = '2023-07-01'; name = [string]$Names.Acr; location = $Region; sku = [ordered]@{ name = 'Premium' }; properties = [ordered]@{ adminUserEnabled = $false; publicNetworkAccess = 'Disabled'; networkRuleBypassOptions = 'AzureServices' } } }
                else { [ordered]@{ type = $t; apiVersion = '2023-07-01'; name = [string]$Names.Acr; location = $Region; sku = [ordered]@{ name = 'Basic' }; properties = [ordered]@{ adminUserEnabled = $false } } }
            }
            'Microsoft.App/managedEnvironments' { [ordered]@{ type = $t; apiVersion = '2025-07-01'; name = [string]$Names.ContainerEnv; location = $Region; properties = [ordered]@{} } }
            'Microsoft.ManagedIdentity/userAssignedIdentities' { [ordered]@{ type = $t; apiVersion = '2023-01-31'; name = [string]$Names.ManagedIdentity; location = $Region } }
            'Microsoft.Sql/servers' {
                if (-not $AdminObjectId -or -not $TenantId) { $null } else {
                    [ordered]@{ type = $t; apiVersion = '2021-11-01'; name = [string]$Names.SqlServer; location = $Region
                        properties = [ordered]@{ version = '12.0'; minimalTlsVersion = '1.2'; publicNetworkAccess = $off; administrators = [ordered]@{ administratorType = 'ActiveDirectory'; azureADOnlyAuthentication = $true
                            login = 'SecurityInsight installer'; sid = $AdminObjectId; tenantId = $TenantId; principalType = $(if ($AdminType -eq 'User') { 'User' } else { 'Application' }) } } }
                }
            }
            # the jobs and the web app (Container Apps, like the environment) and the database (the database server's)
            'Microsoft.App/jobs' { 'same' } 'Microsoft.App/containerApps' { 'same' } 'Microsoft.Sql/servers/databases' { 'same' }
            default { $null }
        }
        if ($r -is [string]) { continue }
        if ($null -eq $r -or -not [string]$r['name']) { $left += $nd.Label; continue }
        $res += $r; $covered += $nd.Label
    }
    @{ Resources = $res; Covered = $covered; Left = $left }
}

function Get-SIInstallRegionProbeRequest {
    <#
        PURE. The ARM deployment VALIDATE request for -Resources (installer rule 9, the method proven live by another product):
        the install's resource group EXISTS -> POST <rg>/providers/Microsoft.Resources/deployments/<name>/validate with the
        resources; it does NOT exist yet -> the same at SUBSCRIPTION scope (a top-level location) whose template makes the
        resource group and a nested deployment into it holding the same resources. Validate creates nothing, not even the
        group. Returns @{ Path; Body (a JSON string) }.
    #>
    param([Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [Parameter(Mandatory)][string]$Region,
          [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Resources, [bool]$ResourceGroupExists, [string]$DeploymentName = 'si-preflight-region')
    $inner = [ordered]@{ '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'; contentVersion = '1.0.0.0'; resources = @($Resources) }
    if ($ResourceGroupExists) {
        $path = '/subscriptions/{0}/resourcegroups/{1}/providers/Microsoft.Resources/deployments/{2}/validate?api-version=2021-04-01' -f $SubscriptionId, $ResourceGroup, $DeploymentName
        $body = [ordered]@{ properties = [ordered]@{ mode = 'Incremental'; template = $inner } }
    } else {
        $path = '/subscriptions/{0}/providers/Microsoft.Resources/deployments/{1}/validate?api-version=2021-04-01' -f $SubscriptionId, $DeploymentName
        $tpl = [ordered]@{ '$schema' = 'https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#'; contentVersion = '1.0.0.0'
            resources = @(
                [ordered]@{ type = 'Microsoft.Resources/resourceGroups'; apiVersion = '2021-04-01'; name = $ResourceGroup; location = $Region; properties = [ordered]@{} },
                [ordered]@{ type = 'Microsoft.Resources/deployments'; apiVersion = '2021-04-01'; name = ($DeploymentName + '-rg'); resourceGroup = $ResourceGroup
                    dependsOn = @(("[resourceId('Microsoft.Resources/resourceGroups', '{0}')]" -f $ResourceGroup))
                    properties = [ordered]@{ mode = 'Incremental'; template = $inner } }) }
        $body = [ordered]@{ location = $Region; properties = [ordered]@{ mode = 'Incremental'; template = $tpl } }
    }
    @{ Path = $path; Body = (ConvertTo-Json -InputObject $body -Depth 30 -Compress) }
}

function ConvertFrom-SIInstallValidateAnswer {
    <#
        PURE. What a deployment VALIDATE answered: @{ State = 'ok' | 'refused' | 'other'; Text }. 200/201 = ok. Any error
        whose code -- anywhere in error.details, nested deployments included -- is RequestDisallowedByAzure = refused (the
        region takes no new resources of that kind for this subscription; proven answer: HTTP 400 InvalidTemplateDeployment
        with details[].code RequestDisallowedByAzure). Anything else (another error, 202, no answer) = other: never a stop
        from this check, the other checks and the create-time catch decide.
    #>
    param($Response)
    if ($null -eq $Response) { return @{ State = 'other'; Text = 'no answer' } }
    $code = [int](Get-SIInstallProp $Response 'StatusCode'); $c = [string](Get-SIInstallProp $Response 'Content')
    if ($code -in 200, 201) { return @{ State = 'ok'; Text = '' } }
    $obj = $null; try { if ($c.Trim()) { $obj = $c | ConvertFrom-Json } } catch { $obj = $null }
    $codes = New-Object System.Collections.Generic.List[string]; $msgs = New-Object System.Collections.Generic.List[string]
    $policies = New-Object System.Collections.Generic.List[string]
    $walk = $null
    $walk = {
        param($e, $depth)
        if ($null -eq $e -or $depth -gt 12) { return }
        foreach ($x in @($e)) {
            if ($null -eq $x) { continue }
            $cd = [string](Get-SIInstallProp $x 'code'); if ($cd) { $codes.Add($cd) }
            $mg = [string](Get-SIInstallProp $x 'message'); if ($mg) { $msgs.Add($mg) }
            # a policy's name: on the error itself, or in additionalInfo[].info (type PolicyViolation)
            foreach ($src in @($x) + @(@(Get-SIInstallProp $x 'additionalInfo') | Where-Object { $_ } | ForEach-Object { Get-SIInstallProp $_ 'info' })) {
                foreach ($pn in 'policyAssignmentDisplayName', 'policyDefinitionDisplayName') {
                    $pv = [string](Get-SIInstallProp $src $pn); if ($pv -and -not $policies.Contains($pv)) { $policies.Add($pv) }
                }
            }
            & $walk (Get-SIInstallProp $x 'error') ($depth + 1)
            & $walk (Get-SIInstallProp $x 'details') ($depth + 1)
        }
    }
    if ($obj) { & $walk $obj 0 }
    # Azure's own refusal stops -- also when another resource of the same answer is refused by a policy
    if ($codes -contains 'RequestDisallowedByAzure' -or $c -match 'RequestDisallowedByAzure') {
        $m = @($msgs | Where-Object { $_ -match '(?i)not accepting|disallowed by azure|new customers' }) | Select-Object -First 1
        return @{ State = 'refused'; Text = $(if ($m) { $m } else { 'RequestDisallowedByAzure' }) }
    }
    # a policy of the customer's refusing the check's test resources, or no right to run the check: NOT KNOWN, never a stop
    if ($codes -contains 'RequestDisallowedByPolicy' -or $c -match 'RequestDisallowedByPolicy') {
        return @{ State = 'unknown'; Text = ('An Azure Policy in your subscription refuses the check''s test resources{0} - the region could not be checked' -f $(if ($policies.Count) { ' (' + ($policies -join ', ') + ')' } else { '' })) }
    }
    if ($code -eq 403) { return @{ State = 'unknown'; Text = 'You may not run Azure''s deployment check here - the region could not be checked' } }
    if ($code -eq 202) { return @{ State = 'other'; Text = 'Azure took the check but did not answer at once' } }
    $first = @($msgs | Select-Object -Last 1) | Select-Object -First 1
    @{ State = 'other'; Text = $(if ($first) { '{0} ({1})' -f $first, (@($codes | Select-Object -Unique) -join ', ') } elseif ($c.Trim()) { $c.Trim() } else { 'HTTP {0}' -f $code }) }
}

function Get-SIInstallNearbyRegions {
    <# PURE. The regions to try instead of -Region, nearest first: its paired region(s), then the other physical regions of
       its geography (the subscription's own /locations answer: metadata.pairedRegion, metadata.geographyGroup,
       metadata.regionType), then the rest of the subscription's physical regions. -Region itself is never in the list. #>
    param([Parameter(Mandatory)][string]$Region, [object[]]$SubscriptionRegions = @())
    $key = ConvertTo-SIInstallRegionKey $Region
    $all = @($SubscriptionRegions | Where-Object { $_ -and [string](Get-SIInstallProp $_ 'name') })
    $phys = @($all | Where-Object { $rt = [string](Get-SIInstallProp (Get-SIInstallProp $_ 'metadata') 'regionType'); -not $rt -or $rt -eq 'Physical' })
    $me = @($all | Where-Object { (ConvertTo-SIInstallRegionKey ([string](Get-SIInstallProp $_ 'name'))) -eq $key }) | Select-Object -First 1
    $geo = [string](Get-SIInstallProp (Get-SIInstallProp $me 'metadata') 'geographyGroup')
    $pair = @(@(Get-SIInstallProp (Get-SIInstallProp $me 'metadata') 'pairedRegion') | Where-Object { $_ } | ForEach-Object { ConvertTo-SIInstallRegionKey ([string](Get-SIInstallProp $_ 'name')) })
    $names = @($phys | ForEach-Object { ConvertTo-SIInstallRegionKey ([string](Get-SIInstallProp $_ 'name')) })
    $same = @($phys | Where-Object { $geo -and [string](Get-SIInstallProp (Get-SIInstallProp $_ 'metadata') 'geographyGroup') -eq $geo } | ForEach-Object { ConvertTo-SIInstallRegionKey ([string](Get-SIInstallProp $_ 'name')) })
    $out = @(@($pair | Where-Object { $names -contains $_ }) + @($same) + @($names) | Where-Object { $_ -and $_ -ne $key } | Select-Object -Unique)
    $out
}

function Invoke-SIInstallRegionValidate {
    <# Installer rule 9: one deployment VALIDATE of -Needs moved to -Region, through the install's ARM helper (the Az seam,
       Invoke-SIAzRestMethod). Never throws, creates nothing. Returns ConvertFrom-SIInstallValidateAnswer's answer plus Left
       (the labels not probed). #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][object[]]$Needs, [Parameter(Mandatory)][string]$Region, [bool]$ResourceGroupExists)
    $v = $Ctx.Values
    $p = Get-SIInstallRegionProbeResources -Needs $Needs -Names $Ctx.Names -Region $Region -TenantId ([string]$v['tenantId']) `
        -AdminObjectId ([string]$Ctx.Facts['userObjectId']) -AdminType $(if ([string]$Ctx.Facts['accountType'] -eq 'User') { 'User' } else { 'Application' }) `
        -PrivateNetwork ([bool]$v['privateNetwork'])
    if (-not @($p.Resources).Count) { return @{ State = 'other'; Text = 'nothing to check'; Left = @($p.Left) } }
    $q = Get-SIInstallRegionProbeRequest -SubscriptionId ([string]$v['subscriptionId']) -ResourceGroup ([string]$Ctx.Names.ResourceGroup) -Region $Region -Resources $p.Resources -ResourceGroupExists $ResourceGroupExists
    $r = $null
    try { $r = Invoke-SIInstallAz -Ctx $Ctx -Command 'Invoke-SIAzRestMethod' -Arguments ([ordered]@{ Method = 'POST'; Path = $q.Path; Payload = $q.Body }) }
    catch { $r = [pscustomobject]@{ StatusCode = 0; Content = [string]$_.Exception.Message } }
    $a = ConvertFrom-SIInstallValidateAnswer -Response $r
    $a['Left'] = @($p.Left)
    $a
}

function Test-SIInstallRegionAcceptsNew {
    <#
        Installer rule 9: does each region of -Needs accept NEW resources in THIS subscription? One deployment VALIDATE per
        region (the Pro database may have its own). A refusal (RequestDisallowedByAzure) also tries the nearby regions
        (Get-SIInstallNearbyRegions, the same validate with that region's resources) and keeps the first -Want that answer
        ok, after at most -MaxTries tries. Returns @{ Refused = @{ Region; Alternatives } or $null; Notes = @(<text>);
        Accepted = @(<region>) }. Never throws, creates nothing.
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][object[]]$Needs, [object[]]$SubscriptionRegions = @(), [int]$Want = 3, [int]$MaxTries = 8)
    $rgExists = $false
    try { $rgExists = $null -ne (Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIAzResourceGroup' -Arguments ([ordered]@{ Name = [string]$Ctx.Names.ResourceGroup; ErrorAction = 'SilentlyContinue' })) } catch { $rgExists = $false }
    $notes = @(); $accepted = @()
    # one group per region, in the order the needs name them (the install's own region first; Group-Object would sort)
    $groups = [ordered]@{}
    foreach ($nd in $Needs) { $k = [string]$nd.Location; if (-not $groups.Contains($k)) { $groups[$k] = New-Object System.Collections.Generic.List[object] }; $groups[$k].Add($nd) }
    foreach ($region in @($groups.Keys)) {
        $g = [pscustomobject]@{ Name = $region; Group = $groups[$region].ToArray() }
        $a = Invoke-SIInstallRegionValidate -Ctx $Ctx -Needs @($g.Group) -Region $region -ResourceGroupExists $rgExists
        if ($a.State -eq 'ok') { $accepted += $region; continue }
        # a policy / no right: NOT KNOWN, said as Azure's words were given (once), and the install goes on
        if ($a.State -eq 'unknown') { if ($notes -notcontains $a.Text) { $notes += $a.Text }; continue }
        if ($a.State -ne 'refused') { $notes += ('Azure''s deployment check could not confirm {0}: {1} -- it is checked when each resource is created' -f $region, $a.Text); continue }
        $alt = @(); $tries = 0
        foreach ($cand in @(Get-SIInstallNearbyRegions -Region $region -SubscriptionRegions $SubscriptionRegions)) {
            if ($alt.Count -ge $Want -or $tries -ge $MaxTries) { break }
            $tries++
            $moved = @($g.Group | ForEach-Object { $o = $_.PSObject.Copy(); $o.Location = $cand; $o })
            if ((Invoke-SIInstallRegionValidate -Ctx $Ctx -Needs $moved -Region $cand -ResourceGroupExists $rgExists).State -eq 'ok') { $alt += $cand }
        }
        return @{ Refused = @{ Region = $region; Alternatives = $alt }; Notes = $notes; Accepted = $accepted }
    }
    @{ Refused = $null; Notes = $notes; Accepted = $accepted }
}

function Get-SIInstallRegionRefusedText {
    <# PURE. The one plain sentence when a region takes no new resources for this subscription (installer rule 9). #>
    param([Parameter(Mandatory)][string]$Region, [string[]]$Alternatives = @())
    $alt = @($Alternatives | Where-Object { $_ })
    '{0} does not accept new resources for this subscription. Choose another region{1}.' -f $Region, $(if ($alt.Count) { ', for example ' + ($alt -join ', ') } else { '' })
}

function Invoke-SIInstallArmGetJson {
    <# #876: a GET over ARM through the Az seam; the parsed body, or $null when it could not be read (never throws). #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string]$Path)
    try {
        $r = Invoke-SIInstallAz -Ctx $Ctx -Command 'Invoke-SIAzRestMethod' -Arguments ([ordered]@{ Method = 'GET'; Path = $Path })
        if ($null -eq $r -or [int](Get-SIInstallProp $r 'StatusCode') -ge 400) { return $null }
        $c = [string](Get-SIInstallProp $r 'Content')
        if (-not $c.Trim()) { return $null }
        return ($c | ConvertFrom-Json)
    } catch { return $null }
}

function Get-SIInstallRunningVersion {
    <#
        The newest SecurityInsight version the engine jobs of the install's resource group run: from the job's image tag
        (v<version>-<12 characters>, Get-SIInstallImageTag); an image named by its digest: the job's label invardia-code-version.
        Neither on any job: the release an update recorded (the tag si-installed). The record is asked last: after a signed way
        back it can still name the newer release. Returns @{ Read; Version }: Read = $false when Azure did not answer the list, or
        there are engine jobs and none names a version; Version '' = no engine job there (a new install).
    #>
    param([Parameter(Mandatory)]$Ctx)
    $no = [pscustomobject]@{ Read = $false; Version = '' }
    $path = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.App/jobs?api-version=2024-03-01' -f [string]$Ctx.Values['subscriptionId'], [uri]::EscapeDataString([string]$Ctx.Names.ResourceGroup)
    $found = New-Object 'System.Collections.Generic.List[version]'; $recorded = New-Object 'System.Collections.Generic.List[version]'; $engine = $false
    $add = { param($List, $Text) $v = $null; if ("$Text".Trim() -match '^\d+(\.\d+){2,3}$' -and [version]::TryParse("$Text".Trim(), [ref]$v)) { $List.Add($v) } }
    # a subscription that never used Container Apps has no jobs, and Azure refuses to list them there (the install registers it). Only when
    # Azure SAID that it is not registered: a state that could not be read says nothing, so the jobs are asked for
    if (@($Ctx.Facts['providersReadOff']) -contains 'Microsoft.App') { return [pscustomobject]@{ Read = $true; Version = '' } }
    for ($page = 0; $path -and $page -lt 20; $page++) {
        try { $r = Invoke-SIInstallAz -Ctx $Ctx -Command 'Invoke-SIAzRestMethod' -Arguments ([ordered]@{ Method = 'GET'; Path = $path }) } catch { return $no }
        $st = [int](Get-SIInstallProp $r 'StatusCode')
        if ($st -eq 404) { break }   # the resource group is not there yet
        if ([string](Get-SIInstallProp $r 'Content') -match '"code"\s*:\s*"MissingSubscriptionRegistration"') { break }   # the same answer, from the list itself
        if ($st -lt 200 -or $st -ge 300) { return $no }
        $j = $null; try { $j = [string](Get-SIInstallProp $r 'Content') | ConvertFrom-Json } catch { return $no }
        foreach ($job in @(Get-SIInstallProp $j 'value')) {
            if (-not $job) { continue }
            $tags = Get-SIInstallProp $job 'tags'
            & $add $recorded (Get-SIInstallProp $tags 'si-installed')
            foreach ($c in @(Get-SIInstallProp (Get-SIInstallProp (Get-SIInstallProp $job 'properties') 'template') 'containers')) {
                $m = [regex]::Match([string](Get-SIInstallProp $c 'image'), '(?i)/si-orchestrator(?::v(\d+(?:\.\d+){2,3})-[0-9a-f]{12})?(?=[:@]|$)')
                if (-not $m.Success) { continue }
                $engine = $true
                & $add $found $(if ($m.Groups[1].Success) { $m.Groups[1].Value } else { Get-SIInstallProp $tags 'invardia-code-version' })
            }
        }
        $next = [string](Get-SIInstallProp $j 'nextLink')
        $path = if ($next) { try { ([uri]$next).PathAndQuery } catch { return $no } } else { '' }
    }
    if (-not $found.Count) { $found = $recorded }
    if (-not $found.Count -and $engine) { return $no }
    [pscustomobject]@{ Read = $true; Version = $(if ($found.Count) { [string]@($found | Sort-Object -Descending)[0] } else { '' }) }
}

function Assert-SIInstallNotOlder {
    <#
        The install command over an install that is there: a release OLDER than what its jobs run is refused before anything is
        changed, unless the SIGNED record of the release says it is a way back ("rollback": true, handed over in memory by the
        launcher that checked it; a launcher saved before 3.1.132 hands nothing over: the person gets the newest one first). The same rule as the updater's at night (Get-SIUpdaterInvardiaCodeDecision, si-upd-0809), both
        editions. A list Azure does not answer stops the install too: nobody can say then what is there. A fourth number is an
        image patch of the same code: it counts only when both versions have one.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $f = [IO.Path]::Combine([string]$Ctx.SIRoot, 'VERSION')
    $mine = $null
    if (-not [IO.File]::Exists($f) -or -not [version]::TryParse([IO.File]::ReadAllText($f).Trim(), [ref]$mine)) {
        throw (New-SIInstallFailure -Message 'The version of this release could not be read, so setup cannot tell whether it is older than what is installed. Nothing was changed.' -ActionText 'Download the installer again and run the install command again:' -Command $Ctx.ResumeCommand)
    }
    $run = Get-SIInstallRunningVersion -Ctx $Ctx
    if (-not $run.Read) {
        throw (New-SIInstallFailure -Message ('Which SecurityInsight version runs in the resource group {0} could not be read from its jobs, so setup cannot tell whether this release ({1}) is older. Nothing was changed.' -f [string]$Ctx.Names.ResourceGroup, $mine) `
            -ActionText 'Run the install command again in a few minutes. If it stays: check that your account may read the resource group (Reader or more); when it may, ask Invardia support. The command:' -Command $Ctx.ResumeCommand)
    }
    if (-not $run.Version) { return }
    $there = [version]$run.Version
    if ($mine.Revision -lt 0 -or $there.Revision -lt 0) { $a = New-Object version($mine.Major, $mine.Minor, $mine.Build); $b = New-Object version($there.Major, $there.Minor, $there.Build) } else { $a = $mine; $b = $there }
    if ($a -ge $b) { return }
    if ($script:SIInstallLauncherRun -and $script:SIInstallLauncherRun['Rollback']) { return }
    $repair = 'You need to do nothing: the installed version keeps running and updates itself. To repair it with setup, or to go back to an older version, ask Invardia support. '
    if (-not $script:SIInstallLauncherRun -or -not $script:SIInstallLauncherRun['RollbackSaid']) {
        # the install file is of an earlier release: it does not say whether this release is meant as a way back
        $line = ''; try { $i = ([IO.File]::ReadAllText([IO.Path]::Combine([string]$Ctx.SIRoot, 'setup', 'install-parameters.json')) | ConvertFrom-Json).installer; $line = [string]$(if ($Ctx.Pro -or $Ctx.Edition -eq 'pro') { $i.proDownloadLine } else { $i.communityDownloadLine }) } catch { }
        throw (New-SIInstallFailure -Message ('SecurityInsight {0} runs in the resource group {1}. The release {2} is older, so it is not installed. Nothing was changed.' -f $run.Version, [string]$Ctx.Names.ResourceGroup, $mine) `
            -ActionText ($repair + 'When Invardia support asked you to install this older release: your install file Install-SecurityInsight.ps1 is from an earlier release and cannot do that. Get it again with this line, then run the install command again:') -Command $line)
    }
    throw (New-SIInstallFailure -Message ('SecurityInsight {0} runs in the resource group {1}. The release {2} is older, and Invardia did not sign it as a way back, so it is not installed. Nothing was changed.' -f $run.Version, [string]$Ctx.Names.ResourceGroup, $mine) `
        -ActionText ($repair + 'To install this release beside it, run the install command with another -ResourceGroup.'))
}

function Get-SIInstallQuotaNeed {
    <#
        PURE apart from loading SecurityInsight's own sizing rules. #876: the Container Apps cores SecurityInsight can use
        at once, from the numbers its sizing sets (setup\_shared\SI-JobSizing.ps1): every engine job at the floor every
        job is raised to (Get-SIJobFloorChange), the pipeline job besides, and for Pro the web app at its largest size
        ($script:SIWebAppMaxCpu). Returns @{ Cores; Jobs; JobCpu; WebAppCpu }.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, [int]$Jobs = 1, [switch]$WebApp)
    $lib = [IO.Path]::Combine($SIRoot, 'setup', '_shared', 'SI-JobSizing.ps1')
    & {
        . $lib
        $floor = Get-SIJobFloorChange -Job ([pscustomobject]@{ name = 'caj-si-sizing-probe'; properties = [pscustomobject]@{ template = [pscustomobject]@{ containers = @([pscustomobject]@{ resources = [pscustomobject]@{ cpu = 0.25; memory = '0.5Gi' } }) }; configuration = [pscustomobject]@{ replicaTimeout = 1800 } } })
        $jobCpu = [double]::Parse([string]$floor.Cpu, [Globalization.CultureInfo]::InvariantCulture)
        $web = if ($WebApp) { [double]$script:SIWebAppMaxCpu } else { 0.0 }
        @{ Cores = ($jobCpu * $Jobs) + $web; Jobs = $Jobs; JobCpu = $jobCpu; WebAppCpu = $web }
    }
}

function Get-SIInstallHandoffResources {
    <# PURE. #876: the token audiences an install signed in by a hand-over needs from the start: Azure Resource Manager,
       Microsoft Graph, Key Vault (the install's keys) and Storage (the jobs' queues) -- and Azure SQL where the install has the database (both versions since 2026-10-18). #>
    param([Parameter(Mandatory)]$Ctx)
    $r = @('https://management.azure.com/', 'https://graph.microsoft.com/', 'https://vault.azure.net/', 'https://storage.azure.com/')
    if ($Ctx.Data -or $Ctx.Pro) { $r += 'https://database.windows.net/' }
    $r
}

function Send-SIInstallSignInEvent {
    <#
        Framework INSTALL-HANDOFF: the ONE progress event 'signin' of a run -- state ok with 'signed in once through Invardia
        (handoff)' or 'signed in in the browser' (an Invardia Support session: 'signed in through the Invardia Support
        session'), or -Failed: a refused hand-over. Detail: the source and the audience NAMES only (taken / signed in here /
        refused with the reason) -- never token content. Sent once per run; never throws.
    #>
    #  -Failed: -Code (a reason code: handoff-refused | token-refused | token-missing | token-expiring) and -Audiences (names);
    #  detail.reason = '<code>: <audiences>', at most 200 characters -- never an exception's text (review L-c)
    param([Parameter(Mandatory)]$Ctx, [switch]$Failed, [ValidateSet('handoff-refused', 'token-refused', 'token-missing', 'token-expiring')][string]$Code = 'handoff-refused', [string[]]$Audiences = @())
    try {
        if ($Ctx['SignInEventSent']) { return }
        $method = [string]$Ctx.Facts['signInMethod']
        $sum = Get-Variable -Scope Global -Name SI_SetupSignInSummary -ValueOnly -ErrorAction Ignore
        $names = { param($keys) @(@($keys) | Where-Object { $_ } | ForEach-Object { ([string]$_).TrimEnd('/') } | Sort-Object -Unique) }
        $detail = [ordered]@{}
        if ($Failed) {
            $state = 'failed'; $msg = 'the sign-in handed over by the installation page was refused'
            $an = @(@($Audiences) | Where-Object { "$_".Trim() } | ForEach-Object { ("$_".Trim().TrimEnd('/')) -replace '[^A-Za-z0-9:/._-]', '' } | Where-Object { $_ } | Sort-Object -Unique)
            $rs = if ($an.Count) { '{0}: {1}' -f $Code, ($an -join ', ') } else { $Code }
            if ($rs.Length -gt 200) { $rs = $rs.Substring(0, 197) + '...' }
            $detail.source = 'handoff'; $detail.reason = $rs
        } elseif ($method -eq 'Handoff') {
            $state = 'ok'; $msg = 'signed in once through Invardia (handoff)'; $detail.source = 'handoff'
            $taken = @(); $fb = @(); $ref = [ordered]@{}
            if ($sum -is [hashtable] -and $sum.Source -eq 'handoff') {
                $taken = & $names $sum.Accepted
                if ($sum.Fallback -is [hashtable]) { $fb = & $names $sum.Fallback.Keys }
                if ($sum.Refused -is [hashtable]) { foreach ($k in @($sum.Refused.Keys | Sort-Object)) { $ref[([string]$k).TrimEnd('/')] = [string]$sum.Refused[$k] } }
            } else {
                $h = $null; try { $h = Get-SISetupHandoff -TenantId ([string]$Ctx.Values['tenantId']) } catch { }
                if ($h -is [hashtable]) {
                    $taken = & $names $h.Tokens.Keys
                    if ($h.Refused -is [hashtable]) { foreach ($k in @($h.Refused.Keys | Sort-Object)) { $ref[([string]$k).TrimEnd('/')] = [string]$h.Refused[$k] } }
                }
            }
            $detail.audiences = @($taken | Where-Object { $fb -notcontains $_ })
            if ($fb.Count) { $detail.signedInHere = @($fb) }
            if ($ref.Count) { $detail.refused = $ref }
        } elseif ($method -eq 'Support') {
            $state = 'ok'; $msg = 'signed in through the Invardia Support session'; $detail.source = 'support'
        } else {
            $state = 'ok'; $msg = 'signed in in the browser'
            $detail.source = if ($sum -is [hashtable] -and $sum.Source -in 'browser', 'cloudshell') { [string]$sum.Source } else { 'browser' }
            $detail.audiences = @('https://management.azure.com')
        }
        # the event contract (every id starts, then ends once, with a duration): 'started', then the result at once
        $null = Send-SIInstallEvent -Ctx $Ctx -StepId 'signin' -State 'started'
        $null = Send-SIInstallEvent -Ctx $Ctx -StepId 'signin' -State $state -DurationMs 0 -Message $msg -Detail $detail
        $Ctx['SignInEventSent'] = $true
    } catch { }
}

function Get-SIInstallHandoffCheck {
    <# #876: which of the needed handed-over tokens are missing or about to run out. @{ Missing; Expired } -- both empty
       when the install did not sign in by a hand-over (or a Support session in the shell answers instead). #>
    #  INSTALL-HANDOFF: a PERSON's hand-over is never stopped here -- an audience it cannot serve falls back to the install's
    #  own sign-in of the same account when it is first needed (SI-SetupSignIn.ps1 Invoke-SIHandoffFallbackToken); only an
    #  APPLICATION's hand-over (no browser fallback) is checked before a step starts.
    param([Parameter(Mandatory)]$Ctx)
    $none = @{ Missing = @(); Expired = @(); Refused = @(); RefusedAudiences = @() }
    if ([string]$Ctx.Facts['signInMethod'] -ne 'Handoff') { return $none }
    $sup = @("$($Ctx.Values['supportAppId'])".Trim() | Where-Object { $_ })
    $h = $null; try { $h = Get-SISetupHandoff -TenantId ([string]$Ctx.Values['tenantId']) -SupportAppId $sup } catch { }
    if (-not ($h -is [hashtable])) { return $none }
    if (-not [bool]$h.IsApp) { return $none }
    $s = Get-SISetupHandoffStatus -Handoff $h -Resources @(Get-SIInstallHandoffResources -Ctx $Ctx) -NowUtc ((& $Ctx.Seams.Now).ToUniversalTime())
    # a needed audience whose token was REFUSED (another app, unreadable, no expiry) is named with its reason, not as missing
    $ref = @(); $refAud = @(); $miss = @()
    foreach ($m in @($s.Missing)) {
        if ($h.Refused -is [hashtable] -and $h.Refused.ContainsKey($m)) { $ref += ('{0} ({1})' -f $m.TrimEnd('/'), [string]$h.Refused[$m]); $refAud += $m.TrimEnd('/') } else { $miss += $m.TrimEnd('/') }
    }
    @{ Missing = $miss; Expired = @($s.Expired | ForEach-Object { $_.TrimEnd('/') }); Refused = $ref; RefusedAudiences = $refAud }
}

function Assert-SIInstallWebAppAdmins {
    <#
        #876: an install that runs as an APPLICATION (the Invardia Support app, a handed-over app sign-in) needs the web app's
        administrators NAMED -- an application cannot sign in to the web app, so it is never made one -- and every name must
        be a user in the directory (read through Microsoft Graph with the install's own sign-in: Directory.Read.All). Throws
        the install failure with one plain line otherwise. A person installing, a package without the web app steps, or no web app: nothing
        to check. Returns the resolved users (Id, UserPrincipalName) and keeps their ids in Facts['webAppAdminIds'].
    #>
    param([Parameter(Mandatory)]$Ctx)
    $v = $Ctx.Values
    if (-not ($Ctx.Data -or $Ctx.Pro) -or -not [bool]$v['webApp'] -or -not (Test-SIInstallSignedInAsApp -Ctx $Ctx)) { return @() }
    $named = @(@($v['webAppAdmins']) | ForEach-Object { "$_" -split '[,;\s]+' } | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if (-not $named.Count) {
        throw (New-SIInstallFailure -Message 'Name at least one person who administers the web app (Web app administrators): the install runs as an application, which cannot sign in to the web app. Nothing was changed.' `
            -ActionText 'Add the people who administer the web app under "Web app administrators" on the installation page (webAppAdmins in config.json), then run the install command again:' -Command $Ctx.ResumeCommand)
    }
    $found = @(); $bad = @()
    foreach ($nm in $named) {
        $u = $null
        try { $u = Invoke-SIInstallGraph -Ctx $Ctx -Uri ('https://graph.microsoft.com/v1.0/users/{0}?$select=id,userPrincipalName,accountEnabled' -f [uri]::EscapeDataString($nm)) } catch { $u = $null }
        if ($u -and [string](Get-SIInstallProp $u 'id')) { $found += [pscustomobject]@{ Id = [string](Get-SIInstallProp $u 'id'); UserPrincipalName = [string](Get-SIInstallProp $u 'userPrincipalName') } }
        else { $bad += $nm }
    }
    if ($bad.Count) {
        throw (New-SIInstallFailure -Message ('These web app administrators are not users in this tenant (or could not be read): {0}. Nothing was changed.' -f ($bad -join ', ')) `
            -ActionText 'Correct "Web app administrators" on the installation page (a user principal name of this tenant, e.g. admin@contoso.onmicrosoft.com), then run the install command again:' -Command $Ctx.ResumeCommand)
    }
    $Ctx.Facts['webAppAdminIds'] = @($found | ForEach-Object { $_.Id })
    $found
}

function Get-SIInstallSupportMissingRoles {
    <#
        #564 (Invardia): the Microsoft Graph application permissions the Invardia support app needs for an install (Setup
        access) that its Graph token does NOT carry -- read from the token's 'roles' claim (the token the install already
        uses, through the Token seam; no extra call). An unreadable token = every one missing (said, never guessed).
    #>
    param([Parameter(Mandatory)]$Ctx)
    $roles = @()
    try {
        $tok = [string](& $Ctx.Seams.Token 'https://graph.microsoft.com')
        $claims = ConvertFrom-SIJwtPayload $tok
        if ($claims -and $claims.PSObject.Properties['roles']) { $roles = @($claims.roles | ForEach-Object { [string]$_ }) }
    } catch { $roles = @() }
    @($script:SIInstallSupportSetupRoles | Where-Object { $roles -notcontains $_ })
}

# Either of these lets the support app consent to the web app's sign-in permissions for the organisation (the step that
# keeps "Approval required" away in a tenant that does not let users consent).
$script:SIInstallSupportConsentRoles = @('DelegatedPermissionGrant.ReadWrite.All', 'Directory.ReadWrite.All')

function Test-SIInstallSupportCanConsent {
    <#
        Can the Invardia support app consent to the web app's sign-in permissions for the organisation? Read from the roles
        of its Microsoft Graph token (the Token seam; no extra call). $true / $false; an unreadable token = $false.
        NOT a stop: without it the install goes on and the web app step ends as a warning with what an administrator does.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $roles = @()
    try {
        $claims = ConvertFrom-SIJwtPayload ([string](& $Ctx.Seams.Token 'https://graph.microsoft.com'))
        if ($claims -and $claims.PSObject.Properties['roles']) { $roles = @($claims.roles | ForEach-Object { [string]$_ }) }
    } catch { $roles = @() }
    [bool](@('DelegatedPermissionGrant.ReadWrite.All', 'Directory.ReadWrite.All' | Where-Object { $roles -contains $_ }).Count)
}

function Resolve-SIInstallResumeFacts {
    <#
        #564 (PIM's install at customer I: a resume skipped the step that set a name, and a later step had none): on a resume, what
        a SKIPPED (done earlier) step would have set is DERIVED when the state does not carry it -- the Pro database
        server's id from the install's names, the managed identity's ids by reading it from the resource group. Never
        throws: a value that cannot be derived stays empty and the step that needs it says so.
    #>
    param([Parameter(Mandatory)]$Ctx)
    $done = @($Ctx.State['completed'])
    $n = $Ctx.Names; $sub = [string]$Ctx.Values['subscriptionId']
    try {
        if (($Ctx.Data -or $Ctx.Pro) -and -not [string]$Ctx.Facts['sqlServerId'] -and $done -contains 'pro-sql' -and [string]$n.SqlServer) {
            $Ctx.Facts['sqlServerId'] = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}' -f $sub, $n.ResourceGroup, $n.SqlServer
        }
        if ((-not [string]$Ctx.Facts['identityClientId'] -or -not [string]$Ctx.Facts['identityPrincipalId']) -and $done -contains 'runtime-identity') {
            $id = Invoke-SIInstallAz -Ctx $Ctx -Command 'Get-SIUserAssignedIdentity' -Arguments ([ordered]@{ ResourceGroupName = $n.ResourceGroup; Name = $n.ManagedIdentity; ErrorAction = 'SilentlyContinue' })
            if ($id) {
                $Ctx.Facts['identityClientId'] = [string](Get-SIInstallProp $id 'ClientId')
                $Ctx.Facts['identityPrincipalId'] = [string](Get-SIInstallProp $id 'PrincipalId')
            }
        }
    } catch { }
}

function Get-SIInstallChangeAnswer {
    <#
        PURE. What a failure tells the person when an ANSWER has to change (another region): @{ ActionText;
        Command } for New-SIInstallFailure. -Set: parameter -> the new value, '' = the person's choice (a placeholder is
        printed). The line is the install's one ready line (Get-SIInstallResumeCommand) with the changed parameter added, so it
        never repeats the refused answer. -PageField: the name of the answer on the installation page (kept for its callers).
    #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][System.Collections.IDictionary]$Set, [Parameter(Mandatory)][string]$PageField, [string]$Lead = '')
    $cmd = [string]$Ctx.ResumeCommand; $lead_ = if ($Lead) { $Lead.TrimEnd() + ' ' } else { '' }
    $open = $false
    foreach ($k in $Set.Keys) {
        $val = [string]$Set[$k]
        if (-not $val) { $open = $true; $val = '<another region>' }
        $cmd += " -{0} '{1}'" -f $k, $val.Replace("'", "''")
    }
    @{ ActionText = ($lead_ + $(if ($open) { 'Fill in this line, then run it (your other answers are kept):' } else { 'Run this line (your other answers are kept):' })); Command = $cmd }
}

function Get-SIInstallRegionAnswer {
    <# PURE. The parameters that name -Region in this install, set to -To ('' = the person chooses): -Location, and
       -SqlLocation when the database's own region is the refused one. #>
    param([Parameter(Mandatory)]$Ctx, [Parameter(Mandatory)][string[]]$Region, [string]$To = '')
    $set = [ordered]@{}
    foreach ($p in @(@('location', 'Location'), @('sqlLocation', 'SqlLocation'))) {
        $have = [string]$Ctx.Values[$p[0]]
        if ($have -and $Region -contains (ConvertTo-SIInstallRegionKey $have)) { $set[$p[1]] = $To }
    }
    if (-not $set.Count) { $set['Location'] = $To }
    $set
}

function Get-SIInstallImageTag {
    <#
        PURE. The tag of the engine image this install builds: v<version>-<12 hex characters>, ALWAYS with the 12 characters. The
        updater reads the version an install runs from exactly that form (SI-UpdaterCore.ps1 Get-SIDeployedVersionFromJobs),
        and so do the other steps that read a job's image. The 12 characters are the first of the commit the package was built
        from; a package that names no commit (the public copy carries no BUILD.json) gets the first 12 of the SHA-256 of its
        version: the same release always gives the same tag, so -Resume finds the image the first run built.
    #>
    param([Parameter(Mandatory)][string]$Version, [AllowNull()][AllowEmptyString()][string]$Commit = '')
    $v = $Version.Trim(); $c = "$Commit".Trim().ToLowerInvariant()
    if ($c -notmatch '^[0-9a-f]{12,64}$') {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $c = -join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes("SecurityInsight $v")) | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
    }
    'v{0}-{1}' -f $v, $c.Substring(0, 12)
}

function Get-SIInstallResumeCommand {
    <#
        #564 (Invardia, customer I 2026-10-10): the command every failure tells the person to run. It downloads the NEWEST release
        of the install's ring, so a re-run after a hotfix picks the fix up and continues (the steps of another release are redone,
        Get-SIInstallResumeRedoSteps). (Invardia's earlier bootstrap, Install-Invardia, is retired: it only says so, so no text names
        it.) An install the LAUNCHER started (-Launcher: the two install lines) resumes through the
        launcher -- the file the person has: the same tenant and subscription, -StatePath when it was given, -ConfigPath only
        when the answers are not the ones kept in the state folder. A launcher that handed nothing over: the answers and the state
        folder are named.
    #>
    param([Parameter(Mandatory)][string]$ConfigPath, [string]$LicencePath, [Parameter(Mandatory)][string]$StateDirectory, [Parameter(Mandatory)][string]$InstallId,
          [hashtable]$Launcher, [string]$TenantId, [string]$SubscriptionId, [bool]$PreflightOnly)
    if ($Launcher) {
        $q = { param($x) "'" + "$x".Replace("'", "''") + "'" }
        $c = './Install-SecurityInsight.ps1 -TenantId {0} -SubscriptionId {1}' -f (& $q $TenantId), (& $q $SubscriptionId)
        if ($InstallId -ne 'securityinsight') { $c += ' -InstallId ' + (& $q $InstallId) }
        if ($ConfigPath -ne [IO.Path]::Combine($StateDirectory, 'config.json')) { $c += ' -ConfigPath ' + (& $q $ConfigPath) }
        if ($LicencePath) { $c += ' -LicencePath ' + (& $q $LicencePath) }
        if ($Launcher['StatePathGiven']) { $c += ' -StatePath ' + (& $q $StateDirectory) }
        # a check-only run kept nothing to resume: the same check again
        return ($c + $(if ($PreflightOnly) { ' -PreflightOnly' } else { ' -Resume' }))
    }
    './Install-SecurityInsight.ps1 -ConfigPath {0}{1} -Resume -StatePath {2}' -f $ConfigPath, $(if ($LicencePath) { ' -LicencePath ' + $LicencePath } else { '' }), $StateDirectory
}

function Invoke-SIGuidedInstallRun {
    <# The install itself; Invoke-SIGuidedInstall runs it isolated from the machine. #>
    param(
        [Parameter(Mandatory)][string]$SIRoot,
        [Parameter(Mandatory)][string]$ConfigPath,
        [string]$LicencePath,
        [scriptblock]$Reporter,
        [switch]$PreflightOnly,
        [switch]$Resume,
        [string]$StatePath,
        [System.Collections.IDictionary]$Seams,
        [string]$SIConfigPath,
        # the install key of a bundle file merged with parameters (Resolve-SIInstallDirectConfig): in memory only, never on disk
        [AllowEmptyString()][string]$InstallKey,
        # framework INSTALL-1: the installer file's edition stamp ('pro' = the copy from invardia.com)
        [AllowEmptyString()][string]$Edition
    )
    $seamSet = Get-SIInstallDefaultSeams
    if ($Seams) { foreach ($k in $Seams.Keys) { if ($Seams[$k] -is [scriptblock]) { $seamSet[$k] = $Seams[$k] } } }
    $say = { param($t, $c) try { & $seamSet.Print $t $c } catch { } }

    # ---- config + parameter file (exit 3) ----
    $specPath = [IO.Path]::Combine($SIRoot, 'setup', 'install-parameters.json')
    try { $spec = [IO.File]::ReadAllText($specPath) | ConvertFrom-Json } catch { & $say ('The parameter file could not be read: {0}' -f $_.Exception.Message) 'Red'; return 3 }
    if (-not (Test-Path -LiteralPath $ConfigPath)) { & $say ('config.json not found: {0}' -f $ConfigPath) 'Red'; return 3 }
    try { $cfg = [IO.File]::ReadAllText($ConfigPath) | ConvertFrom-Json } catch { & $say ('config.json is not valid JSON: {0}' -f $_.Exception.Message) 'Red'; return 3 }
    if ($LicencePath -and -not (Test-Path -LiteralPath $LicencePath)) { & $say ('Licence file not found: {0}' -f $LicencePath) 'Red'; return 3 }
    # (read FIRST: PowerShell names are case-insensitive, so the next line overwrites the -Edition parameter)
    $stampEdition = "$Edition".Trim().ToLowerInvariant()
    $edition = Resolve-SISetupEdition -LicencePath $LicencePath
    # framework INSTALL-1 (owner 2026-11-02, "pro installs from invardia, option 1"): the installer copy from invardia.com is
    # stamped 'pro' -- a Pro install WITHOUT a licence file: the whole environment, nothing runs until the licence is assigned
    if ($edition -ne 'pro' -and $stampEdition -eq 'pro') { $edition = 'pro' }
    $awaitLicence = ($edition -eq 'pro' -and -not "$LicencePath".Trim())
    $check = Test-SIInstallConfig -Config $cfg -Spec $spec -Edition $edition
    if (-not $check.Ok) {
        & $say 'config.json does not match this version''s parameters:' 'Red'
        foreach ($e in $check.Errors) { & $say ('  ' + $e) 'Red' }
        return 3
    }

    # ---- the context ----
    # framework PRO-COMMUNITY-SAME (#1207 (16)): $ctx.Pro decides ONLY the licence steps (the licence, the v2.2 CMDB migration --
    # SI-GuidedInstallPro.ps1). Every other step, job, identity and right is the same in both editions and never asks it.
    $pro = [bool](Get-Command -Name Get-SIInstallProStepTable -ErrorAction SilentlyContinue)
    # the database and web app steps: every package carries them (SI-GuidedInstallData.ps1, both versions)
    $data = [bool](Get-Command -Name Get-SIInstallDataStepTable -ErrorAction SilentlyContinue)
    $steps = Get-SIInstallStepTable
    $proSteps = @{}
    if ($data) { $ds = Get-SIInstallDataStepTable; foreach ($k in $ds.Keys) { $proSteps[$k] = $ds[$k] } }
    if ($pro) { $ps = Get-SIInstallProStepTable; foreach ($k in $ps.Keys) { $proSteps[$k] = $ps[$k] } }
    $verFile = [IO.Path]::Combine($SIRoot, 'VERSION')
    $version = if (Test-Path -LiteralPath $verFile) { ([IO.File]::ReadAllText($verFile)).Trim() } else { '0.0.0' }
    $commitFile = [IO.Path]::Combine($SIRoot, 'SOURCE-COMMIT.txt')
    $commit = if (Test-Path -LiteralPath $commitFile) { (([IO.File]::ReadAllText($commitFile)).Trim() -split '\s+')[0] } else { '' }
    # the build this package is (BUILD.json, stamped when the package was built): printed at the start, kept in the state
    $buildInfo = $null
    try {
        $biLib = [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-BuildInfo.ps1')
        if (-not (Get-Command -Name Read-SIBuildInfo -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $biLib)) { . $biLib }
        if (Get-Command -Name Read-SIBuildInfo -ErrorAction SilentlyContinue) { $buildInfo = Read-SIBuildInfo -SolutionRoot $SIRoot }
    } catch { $buildInfo = $null }
    if (-not $commit -and $buildInfo -and $buildInfo.commit) { $commit = [string]$buildInfo.commit }
    $buildLine = if ($buildInfo) { Format-SIBuildLine $buildInfo } else { '{0} (build unknown)' -f $version }
    # the state folder of THIS tenant and subscription (another one's is never read or written)
    $namedGroup = if (@($check.Explicit) -contains 'resourceGroup') { [string]$check.Values['resourceGroup'] } else { '' }
    $folder = Resolve-SIInstallStateFolder -InstallId $check.InstallId -StatePath $StatePath -TenantId ([string]$check.Values['tenantId']) -SubscriptionId ([string]$check.Values['subscriptionId']) `
        -ResourceGroup $namedGroup -Resume:$Resume
    if (-not $folder.Ok) { & $say $folder.Message 'Red'; return 3 }
    if ($folder.Message) { & $say $folder.Message 'Yellow' }
    $stateDir = $folder.Directory
    $resumeCmd = Get-SIInstallResumeCommand -ConfigPath $ConfigPath -LicencePath $LicencePath -StateDirectory $stateDir -InstallId $check.InstallId `
        -Launcher $script:SIInstallLauncherRun -TenantId ([string]$check.Values['tenantId']) -SubscriptionId ([string]$check.Values['subscriptionId']) -PreflightOnly ([bool]$PreflightOnly)
    $ctx = @{
        InstallId = $check.InstallId; Edition = $edition; Values = $check.Values; Explicit = $check.Explicit; Spec = $spec
        SIRoot = $SIRoot
        LicencePath = $LicencePath; Version = $version; ImageTag = (Get-SIInstallImageTag -Version $version -Commit $commit)
        Seams = $seamSet; Reporter = $Reporter; PreflightOnly = [bool]$PreflightOnly; Pro = ($pro -and $edition -eq 'pro'); Data = $data; ProSteps = $proSteps
        StateDirectory = $stateDir; ResumeCommand = $resumeCmd; AwaitLicence = [bool]$awaitLicence
        Cache = [ordered]@{}; Events = New-Object System.Collections.Generic.List[object]; ScriptLog = New-Object System.Collections.Generic.List[object]
    }
    # #240: the install key (a secret from Invardia's bundle) leaves the answers at once: it is kept only on the context, stored
    # in the Key Vault by the key-vault step, and never reaches a script, the product config, the state file or an event.
    $ctx.InstallKey = ''
    foreach ($p in @(Get-SIInstallProp $spec 'parameters' | Where-Object { [string](Get-SIInstallProp $_ 'type') -eq 'secret' })) {
        $sk = [string](Get-SIInstallProp $p 'key')
        if ($ctx.Values.Contains($sk)) { if ($sk -eq 'installKey') { $ctx.InstallKey = [string]$ctx.Values[$sk] }; $ctx.Values.Remove($sk) }
        $ctx.Explicit = @($ctx.Explicit | Where-Object { $_ -ne $sk })
    }
    if ("$InstallKey".Trim()) {
        # never echoed: the message names the form, not the value
        if ($InstallKey -notmatch '^inv-[^\s]{8,}$') { & $say 'installKey: does not have the expected form of an Invardia install key (inv-...).' 'Red'; return 3 }
        $ctx.InstallKey = $InstallKey.Trim()
    }
    # #564: the context that runs (sub-step and sign-in events, the whole-run failure event) and the sign-in's
    # "waiting: sign-in required for <resource> in tenant <t>" line, posted BEFORE a browser window opens. Both SI_*
    # globals: Invoke-SIGuidedInstall removes them when the install ends. Not a closure (#564: a GetNewClosure() block
    # cannot see the functions this file defines).
    $global:SI_InstallActiveContext = $ctx
    $global:SI_SignInNotify = { param([string]$Resource, [string]$TenantId) Send-SIInstallProgress -Message ('waiting: sign-in required for {0} in tenant {1}' -f $Resource, $(if ("$TenantId".Trim()) { $TenantId } else { 'your organisation' })) }
    # #876: a long wait inside a step (a resource Azure is still making, the image build, the database) says what it waits
    # for, at most once a minute, as a progress event of the running step (SI-SetupArm.ps1 Send-SISetupWaitProgress)
    $global:SI_InstallWaitNotify = { param([string]$Message) Send-SIInstallProgress -Message $Message }
    $global:SI_InstallWaitLastAt = $null
    # framework section 5.5 (OPEN-30): the new default group rg-si is for NEW installs only -- an earlier run of this install (its
    # state, read here before anything is named) keeps the group it has; a group the customer named always wins
    $priorForNames = Read-SIInstallState -Directory $stateDir
    if ($priorForNames -and [string]$priorForNames['installId'] -ne $ctx.InstallId) { $priorForNames = $null }
    $rgPick = Resolve-SIInstallDefaultResourceGroup -Values $ctx.Values -Explicit @($ctx.Explicit) -Edition $edition -Prior $priorForNames
    $ctx.ResourceGroupSource = [string]$rgPick.Source
    if ([string]$rgPick.ResourceGroup -and [string]$rgPick.ResourceGroup -cne [string]$ctx.Values['resourceGroup']) {
        $ctx.Values['resourceGroup'] = [string]$rgPick.ResourceGroup
        if ($rgPick.Source -in @('recorded', 'earlier-run')) { & $say ('An earlier run of this install used the resource group {0}: this run keeps it and its names.' -f $rgPick.ResourceGroup) 'Yellow' }
    }
    $ctx.Names = Get-SIInstallNames -Values $ctx.Values -Explicit $ctx.Explicit -Edition $edition -InstallId $ctx.InstallId
    $ctx.Engines = @($script:SIInstallCommunityEngines)
    # The privilege-tier classifier is made with or without AI classification (owner 2026-11-11: every install tiers from a
    # CURRENT classified catalog): without Azure OpenAI it downloads the daily classified catalog (Select-SIBootstrapEngines
    # keeps it). Earlier versions left it out without AI, and the install stayed on the shipped catalog.
    # owner 2026-11-02 ("license will come automatically when env is deployed. then i login and add"): the FULL package
    # creates the Pro engine jobs also without a licence -- each one checks the licence when it runs and skips until
    # SI-License is in the vault, so adding the licence later needs no second install (a later update re-creates only some).
    # framework PRO-COMMUNITY-SAME (Invardia C6, 2026-11-11): the SAME job set in both editions -- the paid engines' jobs are
    # made in every install and gate on the licence when they run (SI-GuidedInstallData.ps1, both editions)
    if (Get-Command -Name Get-SIInstallProEngines -ErrorAction SilentlyContinue) { $ctx.Engines += @(Get-SIInstallProEngines -Values $ctx.Values) }
    $ctx.Engines = @($ctx.Engines | Select-Object -Unique)
    foreach ($k in $proSteps.Keys) { if (($script:SIInstallProStepIds + $script:SIInstallDataStepIds) -contains $k) { $steps[$k] = $proSteps[$k] } }

    # ---- state (resume) ----
    $prior = Read-SIInstallState -Directory $stateDir
    if ($prior -and [string]$prior['installId'] -ne $ctx.InstallId) { $prior = $null }
    $savedGroup = Get-SIInstallFolderGroup -Directory $stateDir
    $ctx.State = [ordered]@{
        # the group this install made: kept by every run, also one that starts over and stops in its first checks
        resourceGroup = $(if ($savedGroup.Made -and @($savedGroup.Names).Count -eq 1) { [string]$savedGroup.Names[0] } else { '' })
        installId = $ctx.InstallId; tenantId = [string]$ctx.Values['tenantId']; subscriptionId = [string]$ctx.Values['subscriptionId']; edition = $edition; version = $version
        build = [ordered]@{
            display = $(if ($buildInfo) { [string]$buildInfo.display } else { $version })
            commit = $(if ($buildInfo) { [string]$buildInfo.commit } else { '' })
            builtUtc = $(if ($buildInfo) { [string]$buildInfo.builtUtc } else { '' })
            channel = $(if ($buildInfo) { $buildInfo.channel } else { $null })
        }
        seq = $(if ($prior) { [int]$prior['seq'] } else { 0 })
        completed = @(); pending = [ordered]@{}; failedStep = $null; facts = [ordered]@{}
        startedAt = (& $seamSet.Now).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    }
    if ($Resume -and $prior) {
        $ctx.State['completed'] = @($prior['completed'] | Where-Object { $_ })
        if ($prior['pending']) { $ctx.State['pending'] = ConvertTo-SIInstallHashtable $prior['pending'] }
        if ($prior['facts'])   { $ctx.State['facts'] = ConvertTo-SIInstallHashtable $prior['facts'] }
        $redo = @(Get-SIInstallResumeRedoSteps -Prior $prior -Version $version -Commit $(if ($commit) { [string]$commit } else { [string]$ctx.State['build']['commit'] }) -Completed @($ctx.State['completed']))
        if ($redo.Count) {
            $ctx.State['completed'] = @($ctx.State['completed'] | Where-Object { $redo -notcontains $_ })
            & $say ('An earlier run installed another release; this run installs {0} again: {1}.' -f $buildLine, (($redo | ForEach-Object { $script:SIInstallStepTitles[$_] }) -join ', ')) 'Yellow'
        }
    }
    $ctx.Facts = $ctx.State['facts']
    if ($ctx.Facts['infra']) { $ctx.Cache['infra'] = $ctx.Facts['infra'] }
    # #479: a new install key (a new enrollment claim) replaces the stored one -- the vault keeps only the last
    $rot = Get-SIInstallKeyRotation -InstallKey $ctx.InstallKey -Facts $ctx.Facts -Completed @($ctx.State['completed'])
    if ($rot.Rotated) {
        $ctx.State['completed'] = @($rot.Completed)
        & $say 'This run carries a new Invardia install key: it replaces the one an earlier run stored.' 'Yellow'
    }

    & $say ('SecurityInsight {0} -- guided install {1} ({2} edition{3})' -f $buildLine, $ctx.InstallId, $edition, $(if ($PreflightOnly) { ', checks only' } else { '' })) 'Cyan'
    # DATA-SI3-B004: no settings file is written or restored -- a resume in another package copy needs none (the answers are in the
    # state folder's config.json, the settings in the install's database)

    # ---- #479: an enrollment install is always Pro -- without its licence it never falls back to Community (exit 2) ----
    if ($check.Enrollment -and -not $LicencePath) {
        $null = Send-SIInstallEvent -Ctx $ctx -StepId 'licence' -State 'failed' `
            -Message 'This install comes from an enrollment key, but its SecurityInsight Pro licence is not here yet -- Invardia is probably still signing it. Nothing was installed.' `
            -Action ([ordered]@{ text = 'Ask Invardia support for the licence file of this tenant. Then run this line with the path of that file (the install continues where it stopped):'; command = $ctx.ResumeCommand + ' -LicencePath ''<licence file>''' })
        return 2
    }

    # ---- preflight (exit 2) ----
    $plan = @(Get-SIInstallStepPlan -Edition $(if ($ctx.Pro) { 'pro' } else { 'community' }) -PreflightOnly:$PreflightOnly -Options (Get-SIInstallChosenOptions -Values $ctx.Values))
    # a copy without the database steps' file (an older package layout) cannot run them: they are left out, never failed
    if (-not ($ctx.Data -or $ctx.Pro)) { $plan = @($plan | Where-Object { $script:SIInstallDataStepIds -notcontains $_.Id }) }
    $preFailed = $false; $stopChecks = $false
    foreach ($s in @($plan | Where-Object { $_.Preflight })) {
        if ($stopChecks) { $null = Send-SIInstallEvent -Ctx $ctx -StepId $s.Id -State 'skipped' -Message 'Not checked: the sign-in or the target failed first.'; continue }
        $state = Invoke-SIInstallStep -Ctx $ctx -StepId $s.Id -Body $steps[$s.Id]
        if ($state -eq 'failed') { $preFailed = $true; if ($s.Id -in 'preflight-signin', 'preflight-target', 'preflight-rights') { $stopChecks = $true } }
    }
    if ($preFailed) { Save-SIInstallState -Ctx $ctx; return 2 }
    if ($PreflightOnly) { & $say 'All checks passed. Nothing was changed.' 'Green'; return 0 }

    # ---- never beside the automatic update (3.1.132; exit 2) ----
    # An install that is there already (its updater job too): the update runs now = waited for, then refused in words; else setup's
    # mark goes on the updater job. Taken away before the first run (which starts the updater itself) and on every way out.
    if (-not $WhatIfPreference -and (Get-Command -Name Enter-SIDeployMark -ErrorAction SilentlyContinue)) {
        $markSay = $say   # (a name of its own: -Say below is the same name to PowerShell)
        $mark = Enter-SIDeployMark -SubscriptionId ([string]$ctx.Values['subscriptionId']) -ResourceGroup ([string]$ctx.Names.ResourceGroup) -Who setup -Say { param($t) & $markSay $t 'Yellow' } -Arm (Get-SIDeployMarkArm)
        if (-not $mark.Ok) {
            $null = Send-SIInstallEvent -Ctx $ctx -StepId 'preflight-target' -State 'failed' -Message $mark.Why -Action ([ordered]@{ text = 'Then run the install command again:'; command = $resumeCmd })
            Save-SIInstallState -Ctx $ctx
            return 2
        }
    }

    # ---- the install (exit 1) ----
    if ($Resume) {
        Resolve-SIInstallResumeFacts -Ctx $ctx
        # FRAMEWORK INSTALLER RULE 11 on a resume: when the Key Vault step is done, the steps after it write keys and secrets
        # without passing the infrastructure step again (where the vault is set to its shape and read back) -- so the vault is
        # set and read back HERE, before any of them. (A resume that has not passed the Key Vault step reaches the
        # infrastructure step first: the storage / private-network-data / key-vault steps each run it.)
        if (@($ctx.State['completed']) -contains 'key-vault') {
            $vs = Invoke-SIInstallVaultShape -Ctx $ctx
            if (-not $vs.Ok) {
                $null = Send-SIInstallEvent -Ctx $ctx -StepId 'key-vault' -State 'failed' -Message $vs.Message `
                    -Action ([ordered]@{ text = 'Run the install command again: it sets the Key Vault''s network again and reads it back before anything is written to it.'; command = $resumeCmd })
                Save-SIInstallState -Ctx $ctx
                return 1
            }
            if ($vs.Message) { & $say $vs.Message 'Gray' }
            # the steps still to come use the vault as the person who installs NOW; never a stop (they have their own answer)
            if (@('web-app', 'updater-job' | Where-Object { @($ctx.State['completed']) -notcontains $_ }).Count) {
                try { Set-SIInstallKvAccess -Ctx $ctx } catch { & $say ('Your temporary access to the Key Vault could not be given ({0}); the install goes on.' -f (Protect-SIInstallText ([string]$_.Exception.Message))) 'Yellow' }
            }
        }
    }
    foreach ($s in @($plan | Where-Object { -not $_.Preflight -and $_.Id -ne 'completed' })) {
        # The first run is done only when it STARTED: a first run that waited for grants runs on the next resume, once they are
        # made (live 2026-10-06, Community rehearsal: the resume after the grants said "Done in an earlier run" and never ran it).
        $notStarted = ($s.Id -eq 'first-run' -and -not [string]$ctx.Facts['firstRunStarted'])
        # framework installer rule 11 ("ENFORCE IT EVERY RUN"; made, recovered OR FOUND, every resource ends private): the
        # registry's private shape is set and read back on every run of a private install, never "done in an earlier run"
        if ($s.Id -eq 'private-network-registry') { $notStarted = $true }
        if ($Resume -and @($ctx.State['completed']) -contains $s.Id -and -not $notStarted) {
            $null = Send-SIInstallEvent -Ctx $ctx -StepId $s.Id -State 'skipped' -Message 'Done in an earlier run.'
            continue
        }
        # the first run starts the updater itself, and waits for it: setup's own mark is off before that
        if (Get-Command -Name Exit-SIDeployMark -ErrorAction SilentlyContinue) { if ($s.Id -eq 'first-run') { Exit-SIDeployMark } else { Update-SIDeployMark } }
        $state = Invoke-SIInstallStep -Ctx $ctx -StepId $s.Id -Body $steps[$s.Id]
        # #564: a failed step closes the install's SQL firewall rule too (the resume opens it again for its own address)
        # ...and an install that ran as an application hands the database server's administration back to the admin group
        if ($state -eq 'failed') { $null = Close-SIInstallDatabaseAccess -Ctx $ctx; $ctx.State['failedStep'] = $s.Id; Save-SIInstallState -Ctx $ctx; return 1 }
        if ($state -in 'ok', 'skipped' -and @($ctx.State['completed']) -notcontains $s.Id) { $ctx.State['completed'] = @($ctx.State['completed']) + $s.Id }
        $ctx.State['failedStep'] = $null
        if ($s.Id -eq 'resource-group') { $ctx.State['resourceGroup'] = [string]$ctx.Names.ResourceGroup }
        Save-SIInstallState -Ctx $ctx
    }
    # 3.1.122: can SecurityInsight start its five jobs of another identity by itself? Read here, while the database is still open to
    # this run; said below, next to "the automatic updates do not run"
    $js = $null
    if (($ctx.Data -or $ctx.Pro) -and -not $WhatIfPreference -and (Get-Command -Name Test-SIInstallJobStarts -ErrorAction SilentlyContinue)) { $js = Test-SIInstallJobStarts -Ctx $ctx }
    # #564: the install's own SQL firewall rule (AllowSetupHost) is closed at the end -- a close that fails is a warning;
    # the database server's administration goes back to the admin group here too (whichever database step ran last)
    $null = Close-SIInstallDatabaseAccess -Ctx $ctx
    # the updater job is started ONCE at the end of a finished install (as the first run is): the licence record the web
    # app reads then exists now, not only after the night's run (Start-SIInstallUpdaterOnce, Pro only; never fails the install)
    try { if (($ctx.Data -or $ctx.Pro) -and (Get-Command -Name Start-SIInstallUpdaterOnce -ErrorAction SilentlyContinue)) { $null = Start-SIInstallUpdaterOnce -Ctx $ctx } } catch { }
    $outputs = Get-SIInstallOutputs -Ctx $ctx
    # 3.1.115: an install never ends well with an updater that cannot run (Test-SIInstallUpdaterStarts). A run that failed while a
    # right still waits for the right person is said as a warning (the grant is what it waits for); a wrong sign-in never is.
    $us = $null
    $notYet = @()   # what does not work while a right waits: the run then ends as 'not finished', below
    if (($ctx.Data -or $ctx.Pro) -and (Get-Command -Name Test-SIInstallUpdaterStarts -ErrorAction SilentlyContinue)) { $us = Test-SIInstallUpdaterStarts -Ctx $ctx }
    if ($us -and @($us.Bad).Count) {
        $waitsForGrant = -not $us.Hard -and @($ctx.State['pending'].Keys | Where-Object { $_ -in 'grants-outside-rg', 'pro-sql', 'updater-job' }).Count -gt 0
        $ctx.State['completed'] = @(@($ctx.State['completed']) | Where-Object { $_ -notin 'updater-job', 'health-check' }); $ctx.Facts['updaterStarted'] = ''
        $null = Send-SIInstallEvent -Ctx $ctx -StepId 'health-check' -State $(if ($waitsForGrant) { 'warning' } else { 'failed' }) `
            -Message ('The automatic updates do not run: {0}.' -f (@($us.Bad) -join '; ')) `
            -Action ([ordered]@{ text = $(if ($waitsForGrant) { 'Make the grants that are waiting (see above), then run the install command again.' } else { 'Run the install command again: it sets the updater up again and checks it again. If the same message comes back, write to support.' }); command = $resumeCmd })
        $notYet += 'the automatic updates do not run'
        if (-not $waitsForGrant) { $ctx.State['failedStep'] = 'health-check'; Save-SIInstallState -Ctx $ctx; return 1 }
    }
    # 3.1.122: an install never ends well with jobs it can't start (Test-SIInstallJobStarts), also while a grant waits for the right person
    if ($js -and @($js.Jobs).Count) {
        $waitsForGrant = @($ctx.State['pending'].Keys | Where-Object { $_ -in 'grants-outside-rg', 'api-permissions', 'pro-sql', 'updater-job' }).Count -gt 0
        $ctx.State['completed'] = @(@($ctx.State['completed']) | Where-Object { $_ -notin 'updater-job', 'health-check' }); $ctx.Facts['updaterStarted'] = ''
        $null = Send-SIInstallEvent -Ctx $ctx -StepId 'health-check' -State $(if ($waitsForGrant) { 'warning' } else { 'failed' }) `
            -Message ('SecurityInsight is installed, but not finished: it can''t start {0} by itself ({1}).' -f (@($js.Jobs) -join ', '), $js.Why) `
            -Action ([ordered]@{ text = $(if ($waitsForGrant) { 'Make the grants that are waiting (see above), then run the install command again.' } else { 'Run the install command again. If this stays, write to support.' }); command = $resumeCmd })
        $notYet += '{0} can''t be started' -f (@($js.Jobs) -join ', ')
        if (-not $waitsForGrant) { $ctx.State['failedStep'] = 'health-check'; Save-SIInstallState -Ctx $ctx; return 1 }
    }
    # the labels the shared image update reads, on everything this run and the updater's run made (a missing one = a warning)
    $marks = Set-SIInstallImageMarks -Ctx $ctx -WhatIf:([bool]$WhatIfPreference)
    if (@($marks.Missing).Count) {
        $null = Send-SIInstallEvent -Ctx $ctx -StepId 'health-check' -State 'warning' `
            -Message ('The version label could not be written or read back on: {0}{1}. Updates of Microsoft''s images leave these out until they have it.' -f (@($marks.Missing) -join ', '), $(if ($marks.Why) { ' (' + (Get-SIInstallRefusalWords -ErrorText ([string]$marks.Why)) + ')' } else { '' })) `
            -Action ([ordered]@{ text = 'Run the install command again: it writes the labels. The next SecurityInsight update writes them too.'; command = $resumeCmd })
    }
    # the temporary Key Vault access setup gave is taken back LAST, only when nothing above ended this run as failed
    # (Complete-SIInstallKvOfficer; read back; what stays is one line, never a failed install)
    $null = Complete-SIInstallKvOfficer -Ctx $ctx
    # a right that waits for a person is no reason to say "installed" while something does not work: not finished, code 1, and the
    # same command goes on from here once the grants are made
    if ($notYet.Count) {
        $null = Send-SIInstallEvent -Ctx $ctx -StepId 'health-check' -State 'failed' `
            -Message ('The install is not finished: {0}. It waits for the grants that are named above.' -f ($notYet -join '; ')) `
            -Action ([ordered]@{ text = 'Make the grants that are waiting (see above), then run the install command again: it goes on from here.'; command = $resumeCmd })
        $ctx.State['failedStep'] = 'health-check'; Save-SIInstallState -Ctx $ctx
        return 1
    }
    $pendingCount = @($ctx.State['pending'].Keys).Count
    $null = Send-SIInstallEvent -Ctx $ctx -StepId 'completed' -State 'completed' -Outputs $outputs `
        -Message $(if ($pendingCount) { 'SecurityInsight is installed. Some grants are still waiting for the right person (see above).' } else { 'SecurityInsight is installed.' })
    $ctx.State['completedAt'] = (& $seamSet.Now).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $ctx.State['outputs'] = $outputs
    Save-SIInstallState -Ctx $ctx
    0
}
