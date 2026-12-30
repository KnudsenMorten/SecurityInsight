<#
.SYNOPSIS
    Installs SecurityInsight with two lines: line 1 downloads this one small file, line 2 runs it with every setting as a
    parameter. It downloads the SecurityInsight package, checks it and runs its installer with your parameters.

.DESCRIPTION
    The ONE file a person downloads to install SecurityInsight (framework INSTALL-1). Runs in Azure Cloud Shell
    (PowerShell 7) and in PowerShell 7 or Windows PowerShell 5.1 on Windows. It needs no PowerShell module.

    The edition comes with this file, never with a parameter. The copy in the public SecurityInsight repository (and on its
    GitHub releases) installs SecurityInsight Community; the copy Invardia hands out at https://invardia.com/support/si/
    installs SecurityInsight Pro. Both copies take the SAME steps and install the release Invardia has signed for your
    update ring -- never a newer one; only where the package is downloaded from differs:

      1. Signs you in to Azure for -TenantId: in Azure Cloud Shell with no prompt, on a workstation in your browser (no
         device code). On a workstation you sign in twice: here, and again when the installer starts in step 5 (it always
         signs you in itself). A third sign-in, for Exchange Online, comes when the install sets up a shared mailbox. Step 1
         says how many sign-ins to expect.
      2. Asks Invardia for the release of your update ring (-UpdateRing given = that ring; without it, Pro: the ring
         Invardia has ON RECORD for your installation -- a re-run keeps its ring; Community: ring 3, the broad Community
         release). Pro: the SecurityInsight Pro
         package, with that sign-in (Invardia hands it out only to a signed-in admin of a tenant that has an Invardia
         environment with SecurityInsight; no licence is needed: the install deploys with every job parked until the licence
         is assigned). Community: the signed Community release of the ring (no account needed). A refusal stops here with
         Invardia's reason (exit 3); there is no other source.
      3. Checks Invardia's answer exactly as SecurityInsight's updater checks an update: the manifest's signature against
         Invardia's update-signing keys that come with this file, then downloads the package into a NEW, empty folder in
         the temp folder (securityinsight-release-<version>-<random>) and checks its size and SHA-256 against the signed
         manifest. Pro downloads the Pro package from Invardia; Community downloads the public release zip the signed
         manifest names. -Version is not used: both install the release Invardia serves to the ring.
      4. Checks the zip (it opens, it holds setup/Install-SecurityInsight.ps1, its VERSION is the package's) and unpacks it.
      5. Runs the full installer, setup/Install-SecurityInsight.ps1, FROM that folder with exactly the parameters you gave,
         and ends with its exit code.

    After a successful install the downloaded folder is removed (-KeepDownload keeps it). After a stop it is kept, and
    -Resume uses the zip in it again (a small note remembers where it is: ~/clouddrive/invardia/securityinsight-launcher.json
    in Azure Cloud Shell, else .invardia/securityinsight-launcher.json in your user profile): the zip is checked again against
    Invardia's signed answer and unpacked again. When it is gone (a new Cloud Shell session) or is not that file, -Resume
    downloads the package again -- the install keeps its own progress in its state folder, so it still continues where it
    stopped.

    Nothing secret is a parameter, and this file writes no secret anywhere: the keys a feature needs are asked for by the
    installer and go straight to the install's Key Vault.

.PARAMETER TenantId
    The tenant SecurityInsight assesses (GUID). Required (with -SubscriptionId); every other setting has a default.
.PARAMETER SubscriptionId
    The subscription for SecurityInsight's own resources (GUID). Required.
.PARAMETER Location
    The Azure region (default westeurope).
.PARAMETER ResourceGroup
    The resource group, created when it does not exist (default rg-si; an install that already runs keeps its own).
.PARAMETER Owner
    The resource group's 'owner' tag: a team or mailbox (default empty).
.PARAMETER Hosting
    Where SecurityInsight runs: container (Azure Container Apps jobs; the only choice).
.PARAMETER ViaSupportApp
    NOT AVAILABLE in this release (refused): the Invardia Support app never administers the database, so it cannot run an
    install or an install again. Run it signed in as a person. What it was:
    Invardia staff only: the same install, run inside a Connect-InvardiaSupport session for this tenant -- it signs in with
    the session (no browser, no person), so the web app's administrators come from -WebAppAdmins. Refused outside such a
    session or for another tenant, before anything is downloaded.
.PARAMETER WorkspaceMode
    new (default: a dedicated Log Analytics workspace) or existing (with -WorkspaceId).
.PARAMETER WorkspaceName
    The new workspace's name (default log-si).
.PARAMETER WorkspaceId
    With -WorkspaceMode existing: the workspace's resource id.
.PARAMETER SecurityWorkspaceId
    The Microsoft Sentinel / Defender workspace (resource id, optional) Risk Analysis reads.
.PARAMETER CollectionScope
    What SecurityInsight reads in Azure: subscription (default), managementGroup (with -ManagementGroupId) or tenantRoot.
.PARAMETER ManagementGroupId
    The management group, with -CollectionScope managementGroup.
.PARAMETER AiClassification
    Switch: AI classification and summaries with your own Azure OpenAI (-OpenAiEndpoint, -OpenAiDeployment; the key is
    asked for in the shell).
.PARAMETER OpenAiEndpoint
    With -AiClassification: https://<name>.openai.azure.com/
.PARAMETER OpenAiDeployment
    With -AiClassification: the deployment name.
.PARAMETER Shodan
    Switch: Shodan enrichment of public IP addresses (the key is asked for in the shell).
.PARAMETER RunHourUtc
    The daily run's UTC hour, 0-20 (default 4).
.PARAMETER PipelineStartTime
    HH:mm the daily pipeline starts (default 19:00 in the region's local time).
.PARAMETER PipelineTimeZone
    The time zone of -PipelineStartTime, e.g. Europe/Copenhagen (default: this machine's).
.PARAMETER MailMode
    sharedMailbox (default), smtp or none.
.PARAMETER MailFrom
    With sharedMailbox: the mailbox SecurityInsight sends as (default SecurityInsight@<your sign-in domain>).
.PARAMETER MailboxCreate
    With sharedMailbox: create the mailbox when it does not exist ($true, the default; -MailboxCreate $false = it must exist).
.PARAMETER MailTo
    Who receives the reports: only the addresses given here (a list, or one text with commas). Not given: no one yet -- the people are chosen in Get Started (Who gets the reports); the person installing is never added by default.
.PARAMETER SmtpServer
    With -MailMode smtp: the SMTP server.
.PARAMETER SmtpPort
    With -MailMode smtp: the port (default 587).
.PARAMETER SmtpUser
    With -MailMode smtp: the user (empty = anonymous relay; the password is asked for in the shell).
.PARAMETER SmtpFrom
    With -MailMode smtp: the sender address.
.PARAMETER SqlLocation
    The database's region (default swedencentral).
.PARAMETER SqlAdminGroupId
    The Entra group (object id) that administers the database (default: you).
.PARAMETER WebApp
    Install the web app ($true, the default; -WebApp $false = no web app).
.PARAMETER WebAppAlwaysOn
    The web app runs around the clock ($true) or starts on demand ($false, the default: no replica while nobody uses it;
    the first page after a quiet time takes a little longer). Framework WEBAPP-ONDEMAND-1; every update keeps the choice.
.PARAMETER WebAppAccess
    external (default: from the internet behind Entra sign-in) or internal (from your network only).
.PARAMETER WebAppAdmins
    The web app's administrators (UPNs). Required when the install runs as an application.
.PARAMETER ConnectToInvardia
    Switch: Connect this install to Invardia: health reports + updates on request. Off by default for the Community edition
    (nothing that identifies the install is sent); a Pro install is always connected. Changed later with SI_Invardia_Connect.
.PARAMETER AssetTaggingWrites
    Switch: grant asset tagging the rights to write tags (writing is still switched on in the web app).
.PARAMETER UpdateRing
    The release ring this install follows: 1, 2 or 3 (1 = first, 2 = second, 3 = last; ring 0 is reserved for SecurityInsight's own test installations). Given = that ring. Not given: Pro takes the ring Invardia has on
    record for the installation (a re-run never moves it), Community ring 3 (the
    broad Community release). Recorded at install, also without a licence. The launcher installs the release Invardia
    serves to this ring (Pro and Community alike); the signed manifest must name exactly that ring.
.PARAMETER ServiceNowUrl
    https://<instance>.service-now.com (optional).
.PARAMETER PrivateNetwork
    Switch: SecurityInsight in a virtual network only, with private endpoints (give -VnetId, or -VnetAddressPrefix for its
    own network).
.PARAMETER VnetId
    With -PrivateNetwork: your virtual network's resource id (same region; Network Contributor on it).
.PARAMETER VnetAddressPrefix
    With -PrivateNetwork and no -VnetId: a free address range for SecurityInsight's own network, e.g. 10.0.24.0/24.
.PARAMETER VnetName
    The name of SecurityInsight's own network (default vnet-si).
.PARAMETER AppsSubnetName
    The container environment's subnet (default snet-si-apps; at least /27).
.PARAMETER AppsSubnetPrefix
    Its address range, only when the subnet is created.
.PARAMETER EndpointsSubnetName
    The private endpoints' subnet (default snet-si-endpoints; a /28 is enough).
.PARAMETER EndpointsSubnetPrefix
    Its address range, only when the subnet is created.
.PARAMETER PrivateDnsZonesResourceGroupId
    The resource group (resource id) of your central private DNS zones (optional: used, never written to).
.PARAMETER HubVnetId
    Your hub virtual network's resource id (optional): makes the network hand-off list exact.
.PARAMETER LinkZonesToHub
    Switch: SecurityInsight links its web app's DNS zone to the hub itself (needs Network Contributor on the hub).
.PARAMETER PeerToHub
    Switch: SecurityInsight peers its network with the hub in both directions (needs Network Contributor on both).
.PARAMETER ReturnRouteRanges
    With -HubVnetId: the address ranges your people browse from, e.g. '10.0.0.0/16,10.2.0.0/16' (optional). With
    -ReturnRouteNextHop, SecurityInsight's own network gets the route table rt-si on its apps subnet (each range -> your
    firewall) so replies find their way back; on your own network the route is on the network hand-off list.
.PARAMETER ReturnRouteNextHop
    With -ReturnRouteRanges: your hub firewall's private IP, e.g. 10.1.0.4 (the next hop of the return route).
.PARAMETER CustomerManagedKeys
    Switch: encrypt the database, storage and (with -CmkLogAnalytics) Log Analytics with your own key.
.PARAMETER CmkKeyVaultId
    The Key Vault (resource id) that holds the key (default: SecurityInsight's own).
.PARAMETER CmkKeyName
    The key's name (default si-data).
.PARAMETER CmkLogAnalytics
    off (default), cluster-existing (with -LogAnalyticsClusterId) or cluster-new.
.PARAMETER LogAnalyticsClusterId
    With -CmkLogAnalytics cluster-existing: your Log Analytics cluster's resource id.
.PARAMETER SupportAppId
    The Invardia Support app's client id in your tenant (optional; empty = no support access).
.PARAMETER SupportAccess
    troubleshoot (default) or setup.
.PARAMETER InstallId
    The install's name (default securityinsight): its state folder, one per tenant and subscription, keeps the answers,
    so the install continues with -Resume alone (with more than one saved install: -Resume -TenantId -SubscriptionId).
.PARAMETER ConfigPath
    Kept for compatibility only: a file with the answers, keyed as in setup\install-parameters.json. A parameter given
    wins over it. Not needed: every setting is a parameter.
.PARAMETER LicencePath
    Optional, not needed: without it the whole environment is installed with the paid features off; add the licence in
    the web app afterwards.
.PARAMETER Reporter
    { param($event) ... } -- called at the start and end of every step of the installer (its help has the event's fields).
.PARAMETER PreflightOnly
    Run the checks only. Nothing is created, changed or written (the release is still downloaded to the temp folder).
.PARAMETER Resume
    Continue an install that stopped: the release downloaded before is used again (when it is still there), and the
    installer skips the steps already done, with the answers of its first run (a parameter given now changes that one).
.PARAMETER StatePath
    The folder for the install's state file. Default: ~/clouddrive/invardia/<installId>.<tenant id>.<subscription id>
    (one folder per tenant and subscription). A folder that holds another tenant's or subscription's install is refused.
.PARAMETER Version
    Not used: kept so that older install lines still run. Both editions install the release Invardia serves to the
    install's update ring (-UpdateRing).
.PARAMETER KeepDownload
    Keep the downloaded release folder after a successful install (it is always kept after a stop, for -Resume).

.OUTPUTS
    Exit code: the installer's -- 0 installed (warnings included), 1 a step failed (fix it and run again with -Resume),
    2 a check failed, 3 the settings are not valid. 3 also when Invardia cannot be read or refuses the release of the
    ring, or a check of the download fails (nothing was installed).

.EXAMPLE
    Invoke-WebRequest https://invardia.com/support/si/Install-SecurityInsight.ps1 -OutFile Install-SecurityInsight.ps1
    ./Install-SecurityInsight.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>'
    # SecurityInsight Pro (and the trial), the quickest install: every other setting has its default
.EXAMPLE
    Invoke-WebRequest https://github.com/KnudsenMorten/SecurityInsight/releases/latest/download/Install-SecurityInsight.ps1 -OutFile Install-SecurityInsight.ps1
    ./Install-SecurityInsight.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>'
    # SecurityInsight Community, the quickest install: line 1 from the latest public release on GitHub, the same line 2
.EXAMPLE
    Invoke-WebRequest https://invardia.com/support/si/Install-SecurityInsight.ps1 -OutFile Install-SecurityInsight.ps1
    ./Install-SecurityInsight.ps1 -TenantId '00000000-0000-0000-0000-000000000001' -SubscriptionId '00000000-0000-0000-0000-000000000002' -Location 'westeurope' -MailTo 'secops@contoso.com' -PrivateNetwork -VnetId '/subscriptions/00000000-0000-0000-0000-000000000004/resourceGroups/rg-network-spoke/providers/Microsoft.Network/virtualNetworks/vnet-spoke-security' -AppsSubnetName 'snet-si-apps' -AppsSubnetPrefix '10.0.24.0/27' -EndpointsSubnetName 'snet-si-endpoints' -EndpointsSubnetPrefix '10.0.24.32/28' -HubVnetId '/subscriptions/00000000-0000-0000-0000-000000000005/resourceGroups/rg-network-hub/providers/Microsoft.Network/virtualNetworks/vnet-hub' -WebAppAccess internal
    # a private-network install as two lines: line 2 carries only the settings that change
.EXAMPLE
    ./Install-SecurityInsight.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -PreflightOnly
    # the checks only: the release is downloaded to the temp folder, nothing is created, changed or written in Azure
.EXAMPLE
    ./Install-SecurityInsight.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>' -Resume
    # continue an install that stopped, with the release and the answers of its first run (the same line 2 + -Resume)
.NOTES
    Requirements:
      PowerShell 7 (Azure Cloud Shell) or Windows PowerShell 5.1. No PowerShell module.
      Role: Owner (or Contributor + User Access Administrator) -- on the subscription SecurityInsight is installed in
      Role: Privileged Role Administrator (or Global Administrator) -- optional -- on the tenant
      Hosts: both editions: invardia.com (the signed release of the ring), login.microsoftonline.com and
        management.azure.com (the sign-in). SecurityInsight Community also: github.com and
        release-assets.githubusercontent.com (the public release zip the signed manifest names), with
        objects.githubusercontent.com as the older name of the second host. Then the installer's:
        login.microsoftonline.com, management.azure.com, graph.microsoft.com and the install's own Azure resources (the
        full list is on the documentation page)

    Reads: the release of the ring at invardia.com (Pro: the Pro package route, with your sign-in; Community: the Community
    release of the ring, anonymous) and the zip it names. Writes: a new folder in the temp folder (the zip and its unpacked
    files; the sign-in and package-check code the launcher carries is written there too and removed when it ends) and the
    small note with that folder's path; everything else is the installer's. Nothing is written to disk about the sign-in.

.LINK
    https://invardia.com/docs/si/scripts/Install-SecurityInsight/
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    # ---- EXACTLY the full installer's parameters (setup\Install-SecurityInsight.ps1), passed through unchanged. ----
    # tests\pester\SIv3-InstallLauncher.Tests.ps1 fails when the two sets differ in a name, a type, a validation or a default.

    [string]$ConfigPath,
    [string]$TenantId,
    [string]$SubscriptionId,
    [string]$Location,
    [string]$ResourceGroup,
    [string]$Owner,
    [ValidateSet('container')][string]$Hosting,
    [ValidateSet('new', 'existing')][string]$WorkspaceMode,
    [string]$WorkspaceName,
    [string]$WorkspaceId,
    [string]$SecurityWorkspaceId,
    [ValidateSet('subscription', 'managementGroup', 'tenantRoot')][string]$CollectionScope,
    [string]$ManagementGroupId,
    [switch]$AiClassification,
    [string]$OpenAiEndpoint,
    [string]$OpenAiDeployment,
    [switch]$Shodan,
    [ValidateRange(0, 20)][int]$RunHourUtc,
    [string]$PipelineStartTime,
    [string]$PipelineTimeZone,
    [ValidateSet('sharedMailbox', 'smtp', 'none')][string]$MailMode,
    [string]$MailFrom,
    [bool]$MailboxCreate,
    [string[]]$MailTo,
    [string]$SmtpServer,
    [ValidateRange(1, 65535)][int]$SmtpPort,
    [string]$SmtpUser,
    [string]$SmtpFrom,
    [string]$SqlLocation,
    [string]$SqlAdminGroupId,
    [bool]$WebApp,
    [bool]$WebAppAlwaysOn,
    [ValidateSet('external', 'internal')][string]$WebAppAccess,
    [string[]]$WebAppAdmins,
    [switch]$AssetTaggingWrites,
    [switch]$ConnectToInvardia,
    [ValidateSet(0, 1, 2, 3)][int]$UpdateRing,
    [string]$ServiceNowUrl,
    [switch]$PrivateNetwork,
    [string]$VnetId,
    [string]$VnetAddressPrefix,
    [string]$VnetName,
    [string]$AppsSubnetName,
    [string]$AppsSubnetPrefix,
    [string]$EndpointsSubnetName,
    [string]$EndpointsSubnetPrefix,
    [string]$PrivateDnsZonesResourceGroupId,
    [string]$HubVnetId,
    [switch]$LinkZonesToHub,
    [switch]$PeerToHub,
    [string]$ReturnRouteRanges,
    [string]$ReturnRouteNextHop,
    [switch]$CustomerManagedKeys,
    [string]$CmkKeyVaultId,
    [string]$CmkKeyName,
    [ValidateSet('off', 'cluster-existing', 'cluster-new')][string]$CmkLogAnalytics,
    [string]$LogAnalyticsClusterId,
    [string]$SupportAppId,
    [ValidateSet('troubleshoot', 'setup')][string]$SupportAccess,
    [switch]$ViaSupportApp,
    [string]$InstallId = 'securityinsight',
    [string]$LicencePath,
    [scriptblock]$Reporter,
    [switch]$PreflightOnly,
    [switch]$Resume,
    [string]$StatePath,
    [Parameter(DontShow)][System.Collections.IDictionary]$Seams,
    [Parameter(DontShow)][string]$SIConfigPath,
    # ---- this launcher's own ----

    # not used (older install lines still run): both editions install the release Invardia serves to the update ring
    [string]$Version,
    # keep the downloaded release folder after a successful install
    [switch]$KeepDownload,
    # Tests only: Download { param($Url, $OutFile) }, RunInstaller { param($Path, $Arguments) } -> exit code, TempRoot,
    # NoteDir, SignIn { param($TenantId, $SubscriptionId) } -> @{ TenantId; Account; Token }, GetPackage { param($Url, $Token) } ->
    # @{ Status; Body; Error }, TrustedKeys { } -> the update-signing keys, CodeRoot (the package root its code is loaded from),
    # RestHttp (replaces the REST layer's one HTTP call, Invoke-SIAzRestHttp, under the real sign-in), RetrySleep { param($Seconds) }
    # (the wait before a 503 / 429 answer from Invardia is asked again)
    [Parameter(DontShow)][System.Collections.IDictionary]$LauncherSeams
)
#Requires -Version 5.1
# THE CHANNEL (framework INSTALL-1): 'community' in the repository and the GitHub copy; the copy handed to Invardia for
# https://invardia.com/support/si/ says 'pro' (release\Build-SISupportScripts.ps1 Set-SIInstallLauncherStamp). One line.
$script:SIInstallChannel = 'community'
# the release version this copy was built with (stamped by the build; empty in the repository)
$__siLauncherVersion = ''
# THE CODE THE LAUNCHER USES (both editions, framework PRO-COMMUNITY-SAME): SecurityInsight's own setup sign-in
# (setup/_shared/SI-SetupAzure.ps1 and what it loads) and its updater's package check (engine/_shared/SI-InvardiaUpdate.ps1
# with its update-signing keys). release\Build-SISupportScripts.ps1 EMBEDS them below this line in the copy handed to
# Invardia, and release\Publish-SICommunityInstaller.ps1 in the copy on the public release -- readable, each file SHA-256 checked when it is written out -- so the published launcher stays ONE file.
# Empty in the repository: there the launcher uses the files of the package it stands in.
$__siLauncherFiles = [ordered]@{}
$ErrorActionPreference = 'Stop'

$siOwn = @('Version', 'KeepDownload', 'LauncherSeams')
$seam = @{}; if ($LauncherSeams) { foreach ($k in @($LauncherSeams.Keys)) { $seam[[string]$k] = $LauncherSeams[$k] } }

# ---- the version line: first, before anything else is printed ----
$selfVersion = "$__siLauncherVersion".Trim()
if (-not $selfVersion -and $PSScriptRoot) {
    $vf = [IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'VERSION')
    if ([IO.File]::Exists($vf)) { $selfVersion = ([IO.File]::ReadAllText($vf)).Trim() }
}
if (-not $selfVersion) { $selfVersion = 'unknown (not a released copy)' }
Write-Host ('Install-SecurityInsight launcher {0}' -f $selfVersion)
$isPro = ("$script:SIInstallChannel" -eq 'pro')
$editionName = if ($isPro) { 'SecurityInsight Pro' } else { 'SecurityInsight Community' }
Write-Host ('Installs {0}: the release Invardia has signed for your update ring. Documentation: https://invardia.com/docs/si/scripts/Install-SecurityInsight/' -f $editionName)

function Get-SILauncherNotePath {
    <# Where the note that remembers the download folder lives: Cloud Shell's clouddrive, else the user profile. #>
    param([string]$NoteDir)
    if ("$NoteDir".Trim()) { return [IO.Path]::Combine($NoteDir, 'securityinsight-launcher.json') }
    $h = $HOME; if (-not $h) { $h = [Environment]::GetFolderPath('UserProfile') }
    $cd = [IO.Path]::Combine($h, 'clouddrive')
    if ([IO.Directory]::Exists($cd)) { return [IO.Path]::Combine($cd, 'invardia', 'securityinsight-launcher.json') }
    [IO.Path]::Combine($h, '.invardia', 'securityinsight-launcher.json')
}

function Get-SILauncherNoteKey {
    <# PURE. The install's name in the note: the install id, and one short code per tenant and subscription (a hash: the note
       names no tenant), so two installs on one computer never share an entry. #>
    param([string]$InstallId, [string]$TenantId, [string]$SubscriptionId)
    $k = if ("$InstallId".Trim()) { "$InstallId".Trim().ToLowerInvariant() } else { 'securityinsight' }
    if (-not "$TenantId".Trim() -or -not "$SubscriptionId".Trim()) { return $k }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(('{0}|{1}' -f "$TenantId".Trim(), "$SubscriptionId".Trim()).ToLowerInvariant())) } finally { $sha.Dispose() }
    '{0}#{1}' -f $k, (-join ($h[0..5] | ForEach-Object { $_.ToString('x2') }))
}

function Read-SILauncherNote {
    param([string]$Path)
    $o = @{}
    if (-not [IO.File]::Exists($Path)) { return $o }
    try {
        $j = [IO.File]::ReadAllText($Path) | ConvertFrom-Json
        foreach ($p in @($j.PSObject.Properties)) { $o[$p.Name] = $p.Value }
    } catch { }
    $o
}

function Write-SILauncherNote {
    <# The note: per install (Get-SILauncherNoteKey), the download folder and its version only -- never a parameter, never a secret. #>
    param([string]$Path, [hashtable]$Note)
    $d = [IO.Path]::GetDirectoryName($Path)
    if (-not [IO.Directory]::Exists($d)) { [void][IO.Directory]::CreateDirectory($d) }
    [IO.File]::WriteAllText($Path, (ConvertTo-Json -InputObject $Note -Depth 4), (New-Object System.Text.UTF8Encoding($false)))
}

function Find-SILauncherTree {
    <#
        The release tree in an unpacked folder: setup/Install-SecurityInsight.ps1 at its top, or in its one sub-folder (the
        GitHub release), or in that sub-folder's SOLUTIONS/SecurityInsight (the Pro package Invardia serves: a git archive,
        top folder securityinsight-src-<version>/).
    #>
    param([string]$Dir)
    if (-not $Dir -or -not [IO.Directory]::Exists($Dir)) { return '' }
    if ([IO.File]::Exists([IO.Path]::Combine($Dir, 'setup', 'Install-SecurityInsight.ps1'))) { return $Dir }
    $tops = @([IO.Directory]::GetDirectories($Dir))
    if ($tops.Count -ne 1) { return '' }
    if ([IO.File]::Exists([IO.Path]::Combine($tops[0], 'setup', 'Install-SecurityInsight.ps1'))) { return $tops[0] }
    $nested = [IO.Path]::Combine($tops[0], 'SOLUTIONS', 'SecurityInsight')
    if ([IO.File]::Exists([IO.Path]::Combine($nested, 'setup', 'Install-SecurityInsight.ps1'))) { return $nested }
    ''
}

function Test-SILauncherZip {
    <#
        The checks of a downloaded release zip, before anything is unpacked. Returns '' when it is good, else the reason in
        plain words: empty, not the size or SHA-256 the release states, no SHA-256 stated at all, not a zip, no
        setup/Install-SecurityInsight.ps1, or a VERSION that is not the release's version. -AllowBuildNumber (both editions:
        one version format): a release named <VERSION>.<build number> carries the code of VERSION -- the rule SecurityInsight's
        updater applies. A download is used only when its SHA-256 matches the one the release states.
    #>
    param([string]$Path, [string]$Version, [long]$Size = 0, [string]$Sha256 = '', [switch]$AllowBuildNumber)
    if (-not [IO.File]::Exists($Path)) { return 'the download did not complete (no file)' }
    $len = (New-Object IO.FileInfo($Path)).Length
    if ($len -le 0) { return 'the download is empty (0 bytes)' }
    if ($Size -gt 0 -and $len -ne $Size) { return ('the download has {0} bytes, the release states {1}' -f $len, $Size) }
    $want = "$Sha256".Trim().ToLowerInvariant()
    if ($want -notmatch '^[0-9a-f]{64}$') { return 'the release states no SHA-256 for the download, so it cannot be checked' }
    $sha = [System.Security.Cryptography.SHA256]::Create(); $fs = [IO.File]::OpenRead($Path)
    try { $got = -join ($sha.ComputeHash($fs) | ForEach-Object { $_.ToString('x2') }) } finally { $fs.Dispose(); $sha.Dispose() }
    if ($got -ne $want) { return ('the download''s SHA-256 is {0}, the release states {1}' -f $got, $want) }
    if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression.FileSystem }
    $zip = $null
    try { $zip = [System.IO.Compression.ZipFile]::OpenRead($Path) } catch { return 'the download is not a zip that opens' }
    try {
        $names = @($zip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
        $inst = @($names | Where-Object { $_ -match '^([^/]+/)?(SOLUTIONS/SecurityInsight/)?setup/Install-SecurityInsight\.ps1$' } | Sort-Object { $_.Length })
        if (-not $inst.Count) { return 'the zip holds no setup/Install-SecurityInsight.ps1' }
        $prefix = ($inst[0] -replace 'setup/Install-SecurityInsight\.ps1$', '')
        $ve = @($zip.Entries | Where-Object { $_.FullName.Replace('\', '/') -eq ($prefix + 'VERSION') })
        if (-not $ve.Count) { return 'the zip holds no VERSION file' }
        $r = New-Object IO.StreamReader($ve[0].Open())
        try { $zv = $r.ReadToEnd().Trim() } finally { $r.Dispose() }
        $want = "$Version".Trim().TrimStart('v', 'V')
        $same = ($zv -eq $want) -or ($AllowBuildNumber -and $zv -and $want -match ('^' + [regex]::Escape($zv) + '\.\d{1,14}$'))
        if (-not $same) { return ('the zip''s VERSION says {0}, the release is {1}' -f $zv, $want) }
    } finally { $zip.Dispose() }
    ''
}

function Expand-SILauncherZip {
    <# Unpacks the zip into -To, entry by entry: an entry that would land outside -To is refused. #>
    param([string]$Path, [string]$To)
    if (-not ('System.IO.Compression.ZipFile' -as [type])) { Add-Type -AssemblyName System.IO.Compression.FileSystem }
    $root = [IO.Path]::GetFullPath($To).TrimEnd([IO.Path]::DirectorySeparatorChar) + [IO.Path]::DirectorySeparatorChar
    [void][IO.Directory]::CreateDirectory($root)
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($e in $zip.Entries) {
            $rel = $e.FullName.Replace('\', '/')
            $dest = [IO.Path]::GetFullPath([IO.Path]::Combine($root, $rel.Replace('/', [string][IO.Path]::DirectorySeparatorChar)))
            if (-not $dest.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw ('the zip entry {0} points outside the folder' -f $e.FullName) }
            if ($rel.EndsWith('/')) { [void][IO.Directory]::CreateDirectory($dest); continue }
            $dd = [IO.Path]::GetDirectoryName($dest)
            if (-not [IO.Directory]::Exists($dd)) { [void][IO.Directory]::CreateDirectory($dd) }
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $dest, $true)
        }
    } finally { $zip.Dispose() }
}

function Set-SILauncherEditionStamp {
    <#
        The channel to the full installer: the unpacked setup/Install-SecurityInsight.ps1 carries ONE constant line,
        $siEditionStamp = 'community'. The Pro channel writes 'pro' into that line of the unpacked copy (the same one-line
        change the build makes for Invardia's copy). Returns '' when done, else the reason.
    #>
    param([string]$Path, [ValidateSet('pro', 'community')][string]$Edition)
    $bytes = [IO.File]::ReadAllBytes($Path)
    $bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
    $text = (New-Object System.Text.UTF8Encoding($false)).GetString($bytes, $(if ($bom) { 3 } else { 0 }), $bytes.Length - $(if ($bom) { 3 } else { 0 }))
    $rx = '(?m)^\$siEditionStamp = ''[a-z]*''(?=\r?$)'
    $n = [regex]::Matches($text, $rx).Count
    if ($n -ne 1) { return ('the installer holds its edition line {0} times, not once' -f $n) }
    $text = [regex]::Replace($text, $rx, ('$siEditionStamp = ''{0}''' -f $Edition))
    [IO.File]::WriteAllText($Path, $text, (New-Object System.Text.UTF8Encoding($bom)))
    ''
}

function Get-SILauncherResumeDecision {
    <#
        Framework INSTALL-1 / installer rule 12 (owner 2026-11-04: "-Resume never reuses a different package"): on -Resume the
        ZIP downloaded before (-Note: the launcher's note { path; folder; version; channel }, -ZipPath: the zip in that folder)
        is used again ONLY when it is the SAME edition (-Edition: 'pro' | 'community', the note's channel) AND the same version
        this launcher installs now (-Version) AND still has the size and the SHA-256 (-Size, -Sha256) of the signed answer
        this run got. It is then unpacked again into a new folder: the folder unpacked before is never used (a file in it can
        have changed). Anything else is downloaded afresh, said in ONE line; the install itself continues from its OWN saved
        progress (its state folder). Reads the zip only. Returns @{ Reuse; Line }.
    #>
    param($Note, [string]$ZipPath = '', [Parameter(Mandatory)][string]$Edition, [AllowEmptyString()][string]$Version = '', [long]$Size = 0, [AllowEmptyString()][string]$Sha256 = '')
    $label = { param($e) if ("$e" -eq 'pro') { 'Pro' } elseif ("$e" -eq 'community') { 'Community' } elseif ("$e") { "$e" } else { 'of an unknown edition' } }
    $nowV = "$Version".Trim().TrimStart('v', 'V')
    if (-not $Note -or -not "$($Note.folder)".Trim() -or -not "$ZipPath".Trim() -or -not [IO.File]::Exists($ZipPath)) {
        return @{ Reuse = $false; Line = ('Resume: the release zip of the first run is not there any more, so the release ({0} {1}) is downloaded again. The install keeps its own progress, so it still continues where it stopped.' -f $nowV, (& $label $Edition)) }
    }
    $prevV = "$($Note.version)".Trim().TrimStart('v', 'V'); $prevE = "$($Note.channel)".Trim()
    if ($prevE -eq $Edition -and $prevV -and $prevV -eq $nowV) {
        $bad = Test-SILauncherZip -Path $ZipPath -Version $Version -Size $Size -Sha256 $Sha256 -AllowBuildNumber
        if ($bad) { return @{ Reuse = $false; Line = ('Resume: the zip downloaded before cannot be used ({0}), so the release ({1} {2}) is downloaded again. The install continues from its own saved progress.' -f $bad, $nowV, (& $label $Edition)) } }
        return @{ Reuse = $true; Line = ('Resume: using the zip of the release {0} {1} downloaded before ({2}) -- it is the file Invardia''s signed answer names, so nothing is downloaded; it is unpacked again.' -f $prevV, (& $label $prevE), $ZipPath) }
    }
    @{ Reuse = $false; Line = ('Resume: the release downloaded before is {0} {1}; this launcher installs {2} {3} -- downloading it. The install continues from its own saved progress.' -f $(if ($prevV) { $prevV } else { '(unknown version)' }), (& $label $prevE), $nowV, (& $label $Edition)) }
}

function Get-SILauncherPassThrough {
    <# PURE. The parameters for the full installer: every one given, unchanged, except the launcher's own. #>
    param([System.Collections.IDictionary]$Bound, [string[]]$Own = @('Version', 'KeepDownload', 'LauncherSeams'))
    $a = @{}
    foreach ($k in @($Bound.Keys)) { if ([string]$k -notin $Own) { $a[[string]$k] = $Bound[$k] } }
    $a
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE RELEASE OF THE RING, from Invardia -- one path for Pro and Community (framework PRO-COMMUNITY-SAME)
# ---------------------------------------------------------------------------------------------------------------------
function Get-SILauncherPackageUrl {
    <#
        PURE. Where the launcher asks Invardia for the release of the ring -- the address is the ONE difference between the
        editions. Pro: the Pro package route (tenantId always, ring only when one is asked for: without it Invardia answers
        the installation's RECORDED ring, framework INSTALL-1 point 4).
        Community: the Community release of the ring (<base>/api/updates/securityinsight/community/<ring>; ring 3 when none
        is asked for).
    #>
    param([string]$BaseUrl = 'https://invardia.com', [string]$TenantId, [int]$Ring = -1, [ValidateSet('pro', 'community')][string]$Edition = 'pro')
    if ($Edition -eq 'community') { return ('{0}/api/updates/securityinsight/community/{1}' -f "$BaseUrl".Trim().TrimEnd('/'), $(if ($Ring -ge 0) { $Ring } else { 3 })) }
    if (-not "$TenantId".Trim()) { throw 'Get-SILauncherPackageUrl: the Pro package route needs -TenantId' }
    $u = '{0}/api/install/securityinsight/package?tenantId={1}' -f "$BaseUrl".Trim().TrimEnd('/'), [uri]::EscapeDataString("$TenantId".Trim())
    if ($Ring -ge 0) { $u += ('&ring={0}' -f $Ring) }
    $u
}

function Get-SILauncherAnsweredRing {
    <#
        PURE. 3.1.83 (framework INSTALL-1 point 4 + RING-AUTHORITY-1): the ring Invardia's Pro package route answered for a
        call WITHOUT a ring -- the installation's recorded ring, `ring` of the answer (0-3, a whole number). $null when the
        answer names none or not a ring: the launcher then refuses (fail closed) -- it never assumes a ring. The signed
        manifest must then name exactly this ring (Test-SILauncherPackage -Ring).
    #>
    param([AllowEmptyString()][AllowNull()][string]$Body)
    $j = $null
    if ("$Body".Trim()) { try { $j = "$Body" | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null } }
    if (-not $j -or -not $j.PSObject.Properties['ring'] -or $null -eq $j.ring) { return $null }
    $t = "$($j.ring)".Trim()
    if ($t -notmatch '^[0-3]$') { return $null }
    [int]$t
}

function Get-SILauncherAnsweredRingSource {
    <# PURE. 3.1.83: `ringSource` of Invardia's Pro package answer ('record' | 'new' | 'asked'), '' when none. #>
    param([AllowEmptyString()][AllowNull()][string]$Body)
    $j = $null
    if ("$Body".Trim()) { try { $j = "$Body" | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null } }
    if (-not $j -or -not $j.PSObject.Properties['ringSource'] -or $null -eq $j.ringSource) { return '' }
    "$($j.ringSource)".Trim()
}

function Get-SILauncherRouteRefusal {
    <#
        PURE. Why Invardia did not hand out the release of the ring, in plain words: Invardia's own message ({ error, message }) with
        the status and its error code, else a sentence of our own for the status. Never the token.
    #>
    param([int]$Status, [AllowEmptyString()][AllowNull()][string]$Body, [AllowEmptyString()][AllowNull()][string]$ErrorText,
          [ValidateSet('pro', 'community')][string]$Edition = 'pro')
    if ($Status -eq 0) { return ('Invardia could not be reached ({0}) -- check the network (invardia.com) and run the same command again' -f $(if ("$ErrorText".Trim()) { "$ErrorText".Trim() } else { 'no answer' })) }
    $j = $null
    if ("$Body".Trim()) { try { $j = "$Body" | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null } }
    $err = ''; $msg = ''
    if ($j -and $j.PSObject.Properties['error']) { $err = "$($j.error)".Trim() }
    if ($j -and $j.PSObject.Properties['message']) { $msg = ("$($j.message)" -replace '\s+', ' ').Trim() }
    if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 297) + '...' }
    if (-not $msg) {
        $msg = switch ($Status) {
            204 { 'nothing is released to this ring yet' }
            401 { 'Invardia did not accept the sign-in' }
            403 { 'the sign-in is for another tenant than -TenantId' }
            404 { if ($Edition -eq 'community') { 'Invardia has no SecurityInsight Community release for that ring' } else { 'this tenant has no Invardia environment with SecurityInsight, or nothing is released on that ring' } }
            422 { 'Invardia found the request not valid' }
            503 { 'Invardia cannot hand out packages right now' }
            default { 'Invardia answered {0}' -f $Status }
        }
    }
    $hint = switch ($err) {
        'noEnvironment'   { ' Ask Invardia to add SecurityInsight to this tenant''s environment, then run the same command again.' }
        'nothingReleased' { ' Choose another -UpdateRing, or wait until SecurityInsight is released to this ring.' }
        'wrongTenant'     { ' Sign in with an admin of the tenant -TenantId names.' }
        'notSignedIn'     { ' Run the same command again and complete the sign-in.' }
        default           { '' }
    }
    '{0} (HTTP {1}{2}).{3}' -f $msg.TrimEnd('.'), $Status, $(if ($err) { ", $err" } else { '' }), $hint
}

function Invoke-SILauncherPackageGet {
    <# GET the release route: Pro with the admin's ARM token, Community anonymous (-Token ''). Returns @{ Status (0 = no answer); Body; Error;
       RetryAfterHeader }; never throws, and the token is never in what it returns. #>
    param([Parameter(Mandatory)][string]$Url, [AllowEmptyString()][string]$Token = '', [int]$TimeoutSec = 60)
    $h = @{ Accept = 'application/json'; 'User-Agent' = 'SecurityInsight-Installer' }
    if ("$Token".Trim()) { $h['Authorization'] = 'Bearer ' + $Token }
    try {
        $r = Invoke-WebRequest -Method Get -Uri $Url -Headers $h -UseBasicParsing -TimeoutSec $TimeoutSec -ErrorAction Stop
        $c = $r.Content; if ($c -is [byte[]]) { $c = [System.Text.Encoding]::UTF8.GetString($c) }
        return [pscustomobject]@{ Status = [int]$r.StatusCode; Body = [string]$c; Error = ''; RetryAfterHeader = '' }
    } catch {
        $resp = $null; try { $resp = $_.Exception.Response } catch { }
        if (-not $resp) { return [pscustomobject]@{ Status = 0; Body = ''; Error = $(if ("$Token".Trim()) { ("$($_.Exception.Message)").Replace($Token, '<withheld>') } else { "$($_.Exception.Message)" }); RetryAfterHeader = '' } }
        $code = 0; try { $code = [int]$resp.StatusCode } catch { }
        $text = ''
        if ($_.ErrorDetails -and $_.ErrorDetails.Message) { $text = [string]$_.ErrorDetails.Message }
        elseif ($resp -is [System.Net.WebResponse]) { try { $sr = New-Object System.IO.StreamReader($resp.GetResponseStream()); $text = $sr.ReadToEnd(); $sr.Close() } catch { } }
        $ra = ''; if (Get-Command -Name Get-SIInvardiaRetryAfterHeader -ErrorAction SilentlyContinue) { $ra = Get-SIInvardiaRetryAfterHeader $resp }
        return [pscustomobject]@{ Status = $code; Body = $text; Error = ('HTTP {0}' -f $code); RetryAfterHeader = $ra }
    }
}

function Export-SILauncherCode {
    <#
        Writes the code the build embedded into this copy ($__siLauncherFiles: relative path -> @{ Sha256; Text, every line
        prefixed with '|' }) into -To with the package's own layout, and checks each file's SHA-256 first. Returns
        @{ Ok; Reason; Root; Count }. The same text rules as every standalone SecurityInsight script.
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Files, [Parameter(Mandatory)][string]$To)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $n = 0
    try {
        foreach ($k in @($Files.Keys)) {
            $rel = "$k".Replace('\', '/')
            if ($rel -match '(^|/)\.\.(/|$)' -or $rel.StartsWith('/')) { return [pscustomobject]@{ Ok = $false; Reason = ('the embedded file {0} has no safe name' -f $k); Root = ''; Count = $n } }
            $lines = ([string]$Files[$k].Text -replace "`r", '') -split "`n"
            $body = (@($lines | ForEach-Object { if ($_.StartsWith('|')) { $_.Substring(1) } else { $_ } }) -join "`r`n") + "`r`n"
            $hash = -join ($sha.ComputeHash((New-Object System.Text.UTF8Encoding($false)).GetBytes($body)) | ForEach-Object { $_.ToString('x2') })
            if ($hash -ne [string]$Files[$k].Sha256) { return [pscustomobject]@{ Ok = $false; Reason = ('the embedded file {0} is damaged (SHA-256 mismatch) -- download the launcher again' -f $k); Root = ''; Count = $n } }
            $p = [IO.Path]::Combine($To, ($rel -replace '/', [string][IO.Path]::DirectorySeparatorChar))
            $d = [IO.Path]::GetDirectoryName($p)
            if (-not [IO.Directory]::Exists($d)) { [void][IO.Directory]::CreateDirectory($d) }
            [IO.File]::WriteAllText($p, $body, (New-Object System.Text.UTF8Encoding($rel -match '\.ps[dm]?1$')))
            $n++
        }
    } finally { $sha.Dispose() }
    [pscustomobject]@{ Ok = $true; Reason = ''; Root = $To; Count = $n }
}

function Connect-SILauncherAzure {
    <#
        The admin's sign-in for step 1 (both editions), with SecurityInsight's OWN setup sign-in (setup/_shared/SI-SetupAzure.ps1,
        loaded beside this): Azure Cloud Shell's token endpoint with no prompt, else the browser (authorization code + PKCE on
        localhost; never device code), or the Invardia Support session's tokens with -ViaSupportApp. The sign-in stays in
        THIS PowerShell process (memory only). The installer, started from here in the same process, uses it ONLY when it is
        a hand-over of the installation page; a person's own sign-in is set aside (owner rule 2026-11-03, SI-GuidedInstall.ps1
        Get-SIInstallIsolatedGlobalNames) and the installer signs the person in again: the browser once more, Azure Cloud Shell
        with no prompt. How many sign-ins a run asks for: Get-SILauncherSignInPlan. Returns @{ TenantId; Account; Token } (Token =
        an access token for Azure Resource Manager, the one Invardia's Pro package route accepts).
    #>
    param([string]$TenantId, [string]$SubscriptionId, [string]$SupportAppId)
    $ca = @{ ErrorAction = 'Stop' }
    if ("$TenantId".Trim()) { $ca['TenantId'] = "$TenantId".Trim() }
    if ("$SubscriptionId".Trim()) { $ca['SubscriptionId'] = "$SubscriptionId".Trim() }
    # framework INSTALL-HANDOFF: a handed-over APPLICATION token is taken only from the install's Invardia Support app
    if ("$SupportAppId".Trim()) { $ca['SupportAppId'] = @("$SupportAppId".Trim()) }
    $ctx = Connect-SISetupAzure @ca
    $tok = [string](Get-SIAzureToken -Audience Arm)
    $tid = ''; $acct = ''
    if ($ctx) {
        if ($ctx.PSObject.Properties['Tenant'] -and $ctx.Tenant) { $tid = [string]$ctx.Tenant.Id }
        if ($ctx.PSObject.Properties['Account'] -and $ctx.Account) { $acct = [string]$ctx.Account.Id }
    }
    [pscustomobject]@{ TenantId = $tid; Account = $acct; Token = $tok; SignInMethod = $(if ($ctx -and $ctx.PSObject.Properties['SignInMethod']) { [string]$ctx.SignInMethod } else { '' }) }
}

function Test-SILauncherPackage {
    <#
        Invardia's answer for the release of the ring (-Kind code: the Pro package route; -Kind community: the Community
        release of the ring), checked EXACTLY as SecurityInsight's updater checks an update (the
        functions of engine/_shared/SI-InvardiaUpdate.ps1, loaded beside this -- no second implementation): the signature
        over the manifest against the trusted update-signing keys (Test-SIInvardiaManifestSignature), then the signed
        manifest itself -- product securityinsight, the kind asked for, the ring asked for, a version, SHA-256 and size
        (Test-SIInvardiaManifestContent). The unsigned fields of the answer must say what the signed manifest says, and the
        download link must be https. Returns @{ Ok; Reason; Manifest; Version; DownloadUrl; Sequence; Kind }.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Body, [Parameter(Mandatory)][int]$Ring, [AllowNull()][object[]]$TrustedKeys, [ValidateSet('code', 'community')][string]$Kind = 'code')
    $no = { param($why) [pscustomobject]@{ Ok = $false; Reason = $why; Manifest = $null; Version = ''; DownloadUrl = ''; Sequence = -1; Kind = $Kind } }
    $j = $null
    if ("$Body".Trim()) { try { $j = "$Body" | ConvertFrom-Json -ErrorAction Stop } catch { $j = $null } }
    if (-not $j) { return (& $no 'Invardia''s answer is not JSON') }
    $p = { param($n) if ($j.PSObject.Properties[$n] -and $null -ne $j.$n) { [string]$j.$n } else { '' } }
    $sig = Test-SIInvardiaManifestSignature -ManifestB64 (& $p 'manifestB64') -Signature (& $p 'signature') -KeyId (& $p 'keyId') -TrustedKeys $TrustedKeys
    if (-not $sig.Ok) { return (& $no $sig.Reason) }
    $m = $sig.Manifest
    $chk = Test-SIInvardiaManifestContent -Manifest $m -Kind $Kind -Ring $Ring
    # 'hold' is a manual step an UPDATE of an existing install needs: a new install has nothing to step from
    if ($chk.Action -notin @('update', 'hold')) { return (& $no $chk.Reason) }
    foreach ($n in 'version', 'sha256', 'size', 'sequence') {
        $said = (& $p $n).Trim()
        $signed = $(if ($m.PSObject.Properties[$n]) { "$($m.$n)".Trim() } else { '' })
        if ($said -and $said.ToLowerInvariant() -ne $signed.ToLowerInvariant()) { return (& $no ("Invardia's answer names {0} {1}, its signed manifest {2}" -f $n, $said, $signed)) }
    }
    $dl = & $p 'downloadUrl'
    if ($dl -notmatch '^https://[^/\s]+/') { return (& $no 'Invardia''s answer carries no https download link') }
    [pscustomobject]@{ Ok = $true; Reason = ''; Manifest = $m; Version = "$($m.version)".Trim(); DownloadUrl = $dl; Sequence = $chk.Sequence; Kind = $Kind }
}

function Get-SILauncherStoredInstall {
    <#
        The saved install -Resume continues, from the state folders' config.json (written by the installer; the same folders
        and the same choice as its Resolve-SIInstallDirectConfig): -StatePath, else ~/clouddrive/invardia/<installId>.<tenant
        id>.<subscription id> and the folder <installId> of an older release. -TenantId / -SubscriptionId: only that one.
        Returns @{ Found; TenantId; SubscriptionId; SupportAppId; MailMode } -- all but Found only when exactly one fits. Reads only,
        never throws.
    #>
    param([string]$StatePath, [string]$InstallId = 'securityinsight', [string]$TenantId, [string]$SubscriptionId)
    $o = @{ Found = 0; TenantId = ''; SubscriptionId = ''; SupportAppId = ''; MailMode = '' }
    try {
        $id = if ("$InstallId".Trim()) { "$InstallId".Trim() } else { 'securityinsight' }
        $explicit = [bool]"$StatePath".Trim()
        if ($explicit) { $dirs = @("$StatePath".Trim()) } else {
            $h = if ($HOME) { $HOME } else { [Environment]::GetFolderPath('UserProfile') }
            $root = [IO.Path]::Combine($h, 'clouddrive', 'invardia')
            $dirs = @()
            if ([IO.Directory]::Exists($root)) {
                $rx = '^' + [regex]::Escape($id) + '\.[0-9a-f-]{36}\.[0-9a-f-]{36}$'
                $dirs = @([IO.Directory]::GetDirectories($root) | Where-Object { [IO.Path]::GetFileName($_) -match $rx } | Sort-Object)
            }
            $dirs += [IO.Path]::Combine($root, $id)
        }
        $t = "$TenantId".Trim(); $s = "$SubscriptionId".Trim(); $found = [ordered]@{}
        foreach ($d in $dirs) {
            $p = [IO.Path]::Combine($d, 'config.json')
            if (-not [IO.File]::Exists($p)) { continue }
            $c = $null; try { $c = [IO.File]::ReadAllText($p) | ConvertFrom-Json } catch { continue }
            $get = { param($n) if ($c -and $c.PSObject.Properties[$n]) { "$($c.$n)".Trim().ToLowerInvariant() } else { '' } }
            $ct = & $get 'tenantId'; $cs = & $get 'subscriptionId'
            if (-not $explicit -and (-not $ct -or -not $cs)) { continue }
            if (($t -and $ct -and $ct -ne $t) -or ($s -and $cs -and $cs -ne $s)) { continue }
            $k = $ct + '|' + $cs
            if (-not $found.Contains($k)) { $found[$k] = @{ TenantId = $ct; SubscriptionId = $cs; SupportAppId = (& $get 'supportAppId'); MailMode = (Get-SILauncherMailAnswer -Config $c) } }
        }
        $o.Found = $found.Count
        if ($found.Count -eq 1) { $f = @($found.Values)[0]; foreach ($n in 'TenantId', 'SubscriptionId', 'SupportAppId', 'MailMode') { $o[$n] = $f[$n] } }
    } catch { }
    $o
}

function Get-SILauncherSavedSupportAppId {
    <#
        Framework INSTALL-HANDOFF (review N2): on -Resume the launcher is the FIRST reader of the hand-over, but -Resume alone
        does not name -SupportAppId -- it is in the install's saved answers (the state folder's config.json, written by the
        first run: Resolve-SIInstallDirectConfig). Returns that supportAppId (a GUID) or ''. Never throws.
    #>
    param([string]$StatePath, [string]$InstallId = 'securityinsight', [string]$TenantId, [string]$SubscriptionId)
    $v = [string](Get-SILauncherStoredInstall -StatePath $StatePath -InstallId $InstallId -TenantId $TenantId -SubscriptionId $SubscriptionId).SupportAppId
    if ($v -match '^[0-9a-f]{8}-([0-9a-f]{4}-){3}[0-9a-f]{12}$') { return $v }
    ''
}

function Get-SILauncherSignInRoute {
    <#
        How this run signs in, read before the sign-in and in the order Connect-SISetupAzure decides it: 'Support' (an open
        Invardia Support session), 'Handoff' (a sign-in handed over by the installation page), 'CloudShell', 'Session' (a
        person signed in earlier in this PowerShell window), 'App' (this window is signed in as an application), else 'Browser'.
        Reads only, never throws.
    #>
    param([string]$TenantId)
    $has = { param($n) [bool](Get-Command -Name $n -CommandType Function -ErrorAction Ignore) }
    try { if ((& $has 'Get-SISupportSession') -and (Get-SISupportSession)) { return 'Support' } } catch { }
    try { if ((& $has 'Test-SISetupHandoffPresent') -and (Test-SISetupHandoffPresent)) { return 'Handoff' } } catch { }
    try { if ((& $has 'Test-SICloudShell') -and (Test-SICloudShell)) { return 'CloudShell' } } catch { }
    # the state read as it is (Get-SIAzRestState would MAKE an empty one)
    $st = Get-Variable -Scope Global -Name SI_AzRestState -ValueOnly -ErrorAction Ignore
    $c = if ($st -is [hashtable]) { $st['Connection'] } else { $null }
    if ($c -is [hashtable] -and (-not "$TenantId".Trim() -or [string]$c['TenantId'] -eq "$TenantId".Trim() -or [string]$c['Mode'] -eq 'ManagedIdentity')) {
        if ([string]$c['Mode'] -ne 'User') { return 'App' }
        try { if ((& $has 'Test-SISetupUserSignedIn') -and (Test-SISetupUserSignedIn)) { return 'Session' } } catch { }
    }
    'Browser'
}

function Get-SILauncherSignInPlan {
    <#
        PURE: how many times THIS run asks the person to sign in, and the sentence step 1 says it with. @{ Count; Text }.
          Browser     now + the installer's own sign-in (a person's sign-in is never reused, owner rule 2026-11-03)
          Session     signed in already in this window: the installer's own sign-in only
          CloudShell  none: every token, also the one for Exchange Online, comes from Azure Cloud Shell
          Handoff     none for Azure (the installer keeps the hand-over)
          Support     none (the session's tokens; this release refuses the Support app for an install)
          App         none (the installer then refuses an application)
        -Mailbox: the install sets up a shared mailbox. Exchange Online accepts only its own sign-in, so the browser, session
        and hand-over routes get one more.
    #>
    param([Parameter(Mandatory)][ValidateSet('Browser', 'Session', 'CloudShell', 'Handoff', 'Support', 'App')][string]$Route, [switch]$Mailbox, [switch]$Resume)
    if ($Route -eq 'CloudShell') { return @{ Count = 0; Text = 'Azure Cloud Shell signs you in: this run does not ask you to sign in.' } }
    if ($Route -eq 'Support') { return @{ Count = 0; Text = 'The open Invardia Support session is used: this run does not ask you to sign in.' } }
    if ($Route -eq 'App') { return @{ Count = 0; Text = 'This PowerShell window is signed in as an application: you are not asked to sign in here.' } }
    $when = @()
    if ($Route -eq 'Browser') { $when += 'now' }
    if ($Route -ne 'Handoff') { $when += 'when the installer starts (it always signs you in itself)' }
    if ($Mailbox) { $when += ('for Exchange Online, to set up the shared mailbox (only when your tenant has Exchange Online{0})' -f $(if ($Resume) { ' and an earlier run did not finish it' } else { '' })) }
    $n = $when.Count
    $list = if ($n -gt 1) { (@(for ($i = 0; $i -lt $n; $i++) { '{0}) {1}' -f ($i + 1), $when[$i] }) -join '; ') } else { [string]($when -join '') }
    $times = if ($n -eq 1) { 'once' } else { '{0} times' -f $n }
    $text = switch ($Route) {
        'Browser' { 'You sign in {0} in this run: {1}.' -f $times, $list }
        'Session' { 'You are signed in already. You sign in {0} more in this run: {1}.' -f $times, $list }
        'Handoff' {
            ('The sign-in from the installation page is used. ' + $(if ($n) { 'You sign in {0} in this run: {1}.' -f $times, $list } else { 'This run does not ask you to sign in.' }) +
             ' If that sign-in runs out before the install is done, you are asked once more.')
        }
    }
    @{ Count = $n; Text = $text }
}

function Get-SILauncherMailMode {
    <#
        How this install sends its mail, as the installer will read it: -MailMode when given, else the answer in -ConfigPath,
        else on -Resume the saved install's answer, else the default (sharedMailbox, setup/install-parameters.json). The older
        answer 'mail' counts as the installer reads it (true = smtp, false = none). Reads only, never throws.
    #>
    param([string]$MailMode, [string]$ConfigPath, [switch]$Resume, [string]$StatePath, [string]$InstallId = 'securityinsight', [string]$TenantId, [string]$SubscriptionId)
    if ("$MailMode".Trim()) { return "$MailMode".Trim() }
    $m = ''
    if ("$ConfigPath".Trim()) { try { $m = Get-SILauncherMailAnswer -Config ([IO.File]::ReadAllText("$ConfigPath".Trim()) | ConvertFrom-Json) } catch { } }
    elseif ($Resume) { $m = [string](Get-SILauncherStoredInstall -StatePath $StatePath -InstallId $InstallId -TenantId $TenantId -SubscriptionId $SubscriptionId).MailMode }
    if ($m) { $m } else { 'sharedMailbox' }
}

function Get-SILauncherMailAnswer {
    <# PURE: the mail answer of one config.json object: mailMode, else the older 'mail' (true = smtp, false = none), else ''. #>
    param($Config)
    if (-not $Config) { return '' }
    if ($Config.PSObject.Properties['mailMode'] -and "$($Config.mailMode)".Trim()) { return "$($Config.mailMode)".Trim() }
    if ($Config.PSObject.Properties['mail']) { return $(if ("$($Config.mail)" -match '^(?i)true|1$') { 'smtp' } else { 'none' }) }
    ''
}

function Clear-SILauncherHandoff {
    <#
        Framework INSTALL-HANDOFF (review M1 / LOW 3): the hand-over never outlives the launcher -- whatever way it ends (the
        installer returned, a refusal, a download or check failure): SI_HANDOFF_TOKENS is removed if it is still set, a
        sign-in made FROM the hand-over is ended (its tokens and any fallback refresh token), and the held hand-over and its
        Support app id are dropped. Any other sign-in (a person's own browser or Cloud Shell sign-in) is kept. The note to the
        installer that this launcher started it is removed. Never throws.
    #>
    Remove-Variable -Scope Global -Name SI_SetupLauncherRun -ErrorAction SilentlyContinue
    try { [Environment]::SetEnvironmentVariable('SI_HANDOFF_TOKENS', $null); Remove-Item -Path 'env:SI_HANDOFF_TOKENS' -ErrorAction SilentlyContinue } catch { }
    try {
        # read the state as it is (Get-SISignInState would MAKE an empty one when there is none)
        $sst = Get-Variable -Scope Global -Name SI_SetupSignInState -ValueOnly -ErrorAction Ignore
        if ($sst -is [hashtable]) {
            $hs = $sst['Session']
            if ($hs -is [hashtable] -and [string]$hs.Method -eq 'Handoff') {
                if (Get-Command -Name Disconnect-SISetupAzure -ErrorAction SilentlyContinue) { Disconnect-SISetupAzure } else { Disconnect-SISetupUser }
                Remove-Variable -Scope Global -Name SI_SetupSignInState -ErrorAction SilentlyContinue
            }
        }
    } catch { }
    try { if (Get-Command -Name Clear-SISetupHandoff -ErrorAction SilentlyContinue) { Clear-SISetupHandoff } } catch { }
}

$code = 0
$dir = ''
$codeDir = ''
# who this window's own scripts work as, and in which subscription: a copy, the sign-in below changes this same object. Put back at the end
$siAzWas = Get-Variable -Scope Global -Name SI_AzRestState -ValueOnly -ErrorAction Ignore
$siAzWas = if ($siAzWas -is [hashtable]) { $siAzWas.Clone() } else { $null }
if ($siAzWas -and $siAzWas['Cache'] -is [hashtable]) { $siAzWas['Cache'] = $siAzWas['Cache'].Clone() }
$script:SILauncherRecordedRing = $null   # 3.1.83: the ring Invardia answered on record (Pro, no -UpdateRing)
# review N2: on -Resume the Support app id comes from the saved answers -- BEFORE the hand-over is read (the sign-in below)
if ($Resume -and -not "$SupportAppId".Trim()) { $SupportAppId = Get-SILauncherSavedSupportAppId -StatePath $StatePath -InstallId $InstallId -TenantId $TenantId -SubscriptionId $SubscriptionId }
# -Resume without the two ids: the ONE saved install (its tenant is the one signed in to); more than one is asked below
$savedCount = 0
if ($Resume -and -not "$ConfigPath".Trim() -and (-not "$TenantId".Trim() -or -not "$SubscriptionId".Trim())) {
    $savedInstall = Get-SILauncherStoredInstall -StatePath $StatePath -InstallId $InstallId -TenantId $TenantId -SubscriptionId $SubscriptionId
    $savedCount = [int]$savedInstall.Found
    if ($savedCount -eq 1) {
        if (-not "$TenantId".Trim()) { $TenantId = $savedInstall.TenantId }
        if (-not "$SubscriptionId".Trim()) { $SubscriptionId = $savedInstall.SubscriptionId }
    }
}
try {
do {
    # ---- SQLADMIN-SUPPORT-NEVER-1 (3.1.99): never as the Invardia Support app -- refused before anything is read or downloaded ----
    $supOpen = (Get-Module -Name Pester) -and [bool]$seam['SupportAppInstall']   # (the tests of the path that is closed)
    $supNo = 'SecurityInsight cannot be installed as the Invardia Support app, because the database steps need rights the Support app never gets. Run it signed in as a person who has the rights at the customer (Owner of the subscription), without -ViaSupportApp. This opens again when the install does its database steps through its own job. Nothing was downloaded or installed.'
    if ($ViaSupportApp -and -not $supOpen) { Write-Host $supNo -ForegroundColor Red; $code = 3; break }
    # ---- -ViaSupportApp needs the support session for THIS tenant: refused before anything is downloaded ----
    if ($ViaSupportApp) {
        $supState = Get-Variable -Scope Global -Name InvardiaSupportState -ValueOnly -ErrorAction Ignore
        if (-not $supState) { Write-Host 'With -ViaSupportApp, run the install inside a Connect-InvardiaSupport session for this tenant. Nothing was downloaded or installed.' -ForegroundColor Red; $code = 3; break }
        if ("$TenantId".Trim() -and "$($supState.TenantId)".Trim() -ne "$TenantId".Trim()) { Write-Host ('The support session is for tenant {0}, not for -TenantId {1}: connect the session to this tenant first. Nothing was downloaded or installed.' -f $supState.TenantId, $TenantId) -ForegroundColor Red; $code = 3; break }
    }
    # ---- -Resume with more than one saved install: which one is asked, never guessed ----
    if ($savedCount -gt 1) { Write-Host ('{0} installs are saved here. Say which one to continue: run the same command with -TenantId ''<tenant id>'' -SubscriptionId ''<subscription id>''. Nothing was downloaded or installed.' -f $savedCount) -ForegroundColor Red; $code = 3; break }
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        # Windows PowerShell 5.1: Invardia and the download need TLS 1.2
        try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
    }
    $runInstaller = $seam['RunInstaller']
    if (-not $runInstaller) { $runInstaller = { param([string]$Path, [hashtable]$Arguments) $global:LASTEXITCODE = 0; & $Path @Arguments | Out-Host; [int]$LASTEXITCODE } }
    $tempRoot = if ("$($seam['TempRoot'])".Trim()) { "$($seam['TempRoot'])" } else { [IO.Path]::GetTempPath() }
    $notePath = Get-SILauncherNotePath -NoteDir "$($seam['NoteDir'])"
    $noteKey = Get-SILauncherNoteKey -InstallId $InstallId -TenantId $TenantId -SubscriptionId $SubscriptionId
    $steps = 5   # the same steps for both editions

    # ---- 1. -Resume: the ZIP of the first run -- used again ONLY when it is the file the signed answer of THIS run names ----
    # framework INSTALL-1 / installer rule 12 ("-Resume never reuses a different package", owner 2026-11-04): the zip
    # downloaded before is reused only when it is the SAME edition AND version this launcher would install now AND its size
    # and SHA-256 are the ones Invardia signed (Get-SILauncherResumeDecision, decided once the answer is checked below); it is
    # then unpacked again. The folder unpacked before is never used. Otherwise the release is downloaded afresh, said in ONE
    # line. The install continues from its OWN saved progress (its state folder).
    $tree = ''; $treeVersion = ''; $resumeNote = $null; $reused = $false
    if ($Resume) {
        $note = Read-SILauncherNote -Path $notePath
        $resumeNote = $note[$noteKey]
    }

    if (-not $tree) {
        $zipPath = ''; $assetName = ''; $relVersion = ''; $stated = ''; $statedSize = 0L
        # ======== ONE path for both editions (framework PRO-COMMUNITY-SAME): the signed release of the ring, from Invardia ========
        # Pro and Community take the same steps: sign in, ask Invardia for the release its ring serves, check the signed
        # manifest with the updater's own code, download, check size + SHA-256, run the installer. The address and the
        # credential are the only difference: Pro asks the Pro package route with the admin's sign-in; Community reads the
        # Community manifest of the ring (anonymous) and downloads the public release zip the signed manifest names.
        $edition = "$script:SIInstallChannel"
        if ("$Version".Trim()) { Write-Host ('-Version {0} is not used: {1} installs the release Invardia serves to its update ring.' -f "$Version".Trim(), $editionName) -ForegroundColor Yellow }
        # the code this launcher uses: embedded in this copy, else the package this file stands in
        $codeRoot = ''
        if ($__siLauncherFiles.Count) {
            $codeDir = [IO.Path]::Combine($tempRoot, ('securityinsight-launcher-code-' + [guid]::NewGuid().ToString('N').Substring(0, 8)))
            $ex = Export-SILauncherCode -Files $__siLauncherFiles -To $codeDir
            if (-not $ex.Ok) { Write-Host ('This launcher cannot be used: {0}. Nothing was downloaded or installed.' -f $ex.Reason) -ForegroundColor Red; $code = 3; break }
            $codeRoot = $ex.Root
        } elseif ("$($seam['CodeRoot'])".Trim()) {
            $codeRoot = "$($seam['CodeRoot'])".Trim()
        } elseif ($PSScriptRoot) {
            $pkg = Split-Path -Parent $PSScriptRoot
            if ([IO.File]::Exists([IO.Path]::Combine($pkg, 'engine', '_shared', 'SI-InvardiaUpdate.ps1'))) { $codeRoot = $pkg }
        }
        if (-not $codeRoot) { Write-Host ('This copy of the launcher carries no SecurityInsight sign-in and package check, so it cannot install {0}. Download it again ({1}). Nothing was downloaded or installed.' -f $editionName, $(if ($isPro) { 'https://invardia.com/support/si/Install-SecurityInsight.ps1' } else { 'https://github.com/KnudsenMorten/SecurityInsight/releases/latest/download/Install-SecurityInsight.ps1' })) -ForegroundColor Red; $code = 3; break }
        $loads = @('engine/_shared/SI-InvardiaUpdate.ps1')
        if (-not $seam['SignIn']) { $loads = @('setup/_shared/SI-SetupAzure.ps1') + $loads }
        $loadFailed = ''
        foreach ($__rel in $loads) {
            $__siLauncherLoad = [IO.Path]::Combine($codeRoot, ($__rel -replace '/', [string][IO.Path]::DirectorySeparatorChar))
            try { . $__siLauncherLoad } catch { $loadFailed = ('{0}: {1}' -f $__rel, $_.Exception.Message); break }
        }
        if ($loadFailed) { Write-Host ('This launcher cannot be used: its code did not load ({0}). Nothing was downloaded or installed.' -f $loadFailed) -ForegroundColor Red; $code = 3; break }
        # tests only: the REST layer's ONE HTTP call (Invoke-SIAzRestHttp) answered by the test -- the sign-in is still SecurityInsight's own
        if ($seam['RestHttp']) { Set-Item -Path 'function:script:Invoke-SIAzRestHttp' -Value $seam['RestHttp'] }

        # ---- 1. sign in; how many sign-ins the whole run asks for is said first (3.1.123) ----
        Write-Host ('Step 1 of {0}: signing in to Azure{1}' -f $steps, $(if ("$TenantId".Trim()) { ' (tenant {0})' -f "$TenantId".Trim() } else { '' }))
        # a check-only run never reaches the mail step
        $setsUpMailbox = -not $PreflightOnly -and -not $WhatIfPreference -and (Get-SILauncherMailMode -MailMode $MailMode -ConfigPath $ConfigPath -Resume:$Resume -StatePath $StatePath -InstallId $InstallId -TenantId $TenantId -SubscriptionId $SubscriptionId) -eq 'sharedMailbox'
        Write-Host ('  {0}' -f (Get-SILauncherSignInPlan -Route (Get-SILauncherSignInRoute -TenantId $TenantId) -Mailbox:$setsUpMailbox -Resume:$Resume).Text)
        $signIn = $seam['SignIn']
        if (-not $signIn) { $signIn = { param([string]$T, [string]$S, [string]$A) Connect-SILauncherAzure -TenantId $T -SubscriptionId $S -SupportAppId $A } }
        $who = $null; $signInWhy = ''
        try { $who = & $signIn "$TenantId".Trim() "$SubscriptionId".Trim() "$SupportAppId".Trim() } catch { $signInWhy = "$($_.Exception.Message)" }
        if (-not $who -or -not "$($who.Token)".Trim()) {
            Write-Host ('The Azure sign-in did not complete{0}. Nothing was downloaded or installed. Run the same command again and complete the sign-in (in Azure Cloud Shell it is automatic; on a workstation a browser window opens).' -f $(if ($signInWhy) { ': ' + $signInWhy } else { '' })) -ForegroundColor Red
            $code = 3; break
        }
        # also without -ViaSupportApp: a sign-in that turns out to be the Support app's (an open support session, a hand-over)
        $isSup = ($who.PSObject.Properties['SignInMethod'] -and "$($who.SignInMethod)" -eq 'Support') -or ("$SupportAppId".Trim() -and "$($who.Account)".Trim() -ieq "$SupportAppId".Trim())
        if ($isSup -and -not $supOpen) { Write-Host $supNo -ForegroundColor Red; $code = 3; break }
        $tid = if ("$TenantId".Trim()) { "$TenantId".Trim() } else { "$($who.TenantId)".Trim() }
        if ($tid -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$') { Write-Host 'The tenant is not known: give -TenantId (the tenant id, a GUID). Nothing was downloaded or installed.' -ForegroundColor Red; $code = 3; break }
        if ("$($who.Account)".Trim()) { Write-Host ('  signed in as {0} (tenant {1})' -f "$($who.Account)".Trim(), $tid) }

        # ---- 2. ask Invardia for the release of the ring ----
        $ringAsked = if ($PSBoundParameters.ContainsKey('UpdateRing')) { [int]$UpdateRing } else { -1 }
        # 3.1.83 (framework INSTALL-1 point 4 + RING-AUTHORITY-1): Pro without -UpdateRing asks WITHOUT a ring and takes the
        # ring Invardia has on record (read from its answer below; -1 until then); Community without it: ring 3, as before
        $ringSigned = if ($ringAsked -ge 0) { $ringAsked } elseif ($isPro) { -1 } else { 3 }
        $url = Get-SILauncherPackageUrl -TenantId $tid -Ring $ringAsked -Edition $edition
        Write-Host ('Step 2 of {0}: asking Invardia for the {1} release of {2}' -f $steps, $editionName, $(if ($ringSigned -ge 0) { 'ring {0}{1}' -f $ringSigned, $(if ($ringAsked -lt 0) { ' (the default)' } else { '' }) } else { 'the ring Invardia has on record for this installation' }))
        $getPackage = $seam['GetPackage']
        if (-not $getPackage) { $getPackage = { param([string]$Url, [string]$Token) Invoke-SILauncherPackageGet -Url $Url -Token $Token } }
        # Pro: the admin's ARM token (Invardia hands the Pro package only to a signed-in admin of the tenant); Community: anonymous
        $bearer = if ($isPro) { "$($who.Token)" } else { '' }
        $ans = $null
        # 503 / 429 (invardia.com deploying, or asking to slow down): asked again after Retry-After (at most 120 s; 30 s without
        # one), at most 3 attempts (Invoke-SIInvardiaRetry, engine/_shared/SI-InvardiaRetry.ps1) -- a GET, so asking again changes nothing
        $raWait = { param($st, $s, $n) Write-Host ('  Invardia answered {0} -- asking again in {1} s (attempt {2} of 3)' -f $st, $s, ($n + 1)) -ForegroundColor Yellow }
        try { $ans = Invoke-SIInvardiaRetry -Call { & $getPackage $url $bearer } -Sleep $seam['RetrySleep'] -OnWait $raWait } catch { $ans = [pscustomobject]@{ Status = 0; Body = ''; Error = "$($_.Exception.Message)" } }
        $who = $null; $bearer = ''   # the token is not kept by the launcher (a hand-over stays in the process for the installer)
        if (-not $ans -or [int]$ans.Status -ne 200) {
            $why = Get-SILauncherRouteRefusal -Status $(if ($ans) { [int]$ans.Status } else { 0 }) -Body $(if ($ans) { [string]$ans.Body } else { '' }) -ErrorText $(if ($ans -and $ans.PSObject.Properties['Error']) { [string]$ans.Error } else { '' }) -Edition $edition
            Write-Host ('Invardia did not hand out the {0} release: {1}' -f $editionName, $why) -ForegroundColor Red
            Write-Host ('Nothing was downloaded or installed. {0} installs only from Invardia''s signed release of its ring.' -f $editionName) -ForegroundColor Red
            $code = 3; break
        }
        if ($ringSigned -lt 0) {
            # the ring on record, as Invardia answered it -- none = refused (never an assumed ring); the signed manifest is then
            # checked against exactly this ring (fail closed, UPDATE-1.7)
            $ringRec = Get-SILauncherAnsweredRing -Body ([string]$ans.Body)
            if ($null -eq $ringRec) { Write-Host ('Invardia''s answer names no ring on record for this installation. Nothing was downloaded or installed. Run again with -UpdateRing 1, 2 or 3, or ask Invardia support.') -ForegroundColor Red; $code = 3; break }
            # the route documents ringSource 'record' (the installation's recorded ring) or 'new' (ring 3 for a new one): any
            # other or none = not a ring Invardia vouches for -- refused (fail closed)
            $ringSrc = Get-SILauncherAnsweredRingSource -Body ([string]$ans.Body)
            if ($ringSrc -notin 'record', 'new') { Write-Host ('Invardia''s answer does not confirm the ring on record for this installation. Nothing was downloaded or installed. Run again with -UpdateRing 1, 2 or 3, or ask Invardia support.' -f $ringSrc) -ForegroundColor Red; $code = 3; break }
            $ringSigned = [int]$ringRec
            $script:SILauncherRecordedRing = $ringSigned
            Write-Host ('  Invardia has ring {0} on record for this installation: its release is installed, and the install keeps ring {0}' -f $ringSigned)
        }
        $trusted = if ($seam['TrustedKeys']) { @(& $seam['TrustedKeys']) } else { @((Get-SIInvardiaTrustedKeys).Keys) }
        $chk = Test-SILauncherPackage -Body ([string]$ans.Body) -Ring $ringSigned -TrustedKeys $trusted -Kind $(if ($isPro) { 'code' } else { 'community' })
        if (-not $chk.Ok) { Write-Host ('Invardia''s answer cannot be used: {0}. Nothing was downloaded or installed.' -f $chk.Reason) -ForegroundColor Red; $code = 3; break }
        $relVersion = $chk.Version
        Write-Host ('  SecurityInsight {0} (ring {1}, sequence {2}): the manifest''s signature verifies with Invardia''s update-signing key' -f $relVersion, $ringSigned, $chk.Sequence)
        $assetName = Get-SIInvardiaArchiveName -Kind $chk.Kind -Version $relVersion -Archive $(if ($chk.Manifest.PSObject.Properties['archive']) { "$($chk.Manifest.archive)" } else { '' })
        $stated = "$($chk.Manifest.sha256)".Trim().ToLowerInvariant(); try { $statedSize = [long]$chk.Manifest.size } catch { $statedSize = 0L }
        $earlierZip = if ($resumeNote -and "$($resumeNote.folder)".Trim()) { [IO.Path]::Combine("$($resumeNote.folder)".Trim(), $assetName) } else { '' }
        if ($Resume) {
            $rd = Get-SILauncherResumeDecision -Note $resumeNote -ZipPath $earlierZip -Edition $edition -Version $relVersion -Size $statedSize -Sha256 $stated
            Write-Host $rd.Line -ForegroundColor $(if ($rd.Reuse) { 'Gray' } else { 'Yellow' })
            $reused = [bool]$rd.Reuse
        }

        # ---- 3. into a NEW, empty folder: the zip kept from the first run, or the download (size and SHA-256 of the signed manifest) ----
        $dir = [IO.Path]::Combine($tempRoot, ('securityinsight-release-{0}-{1}' -f $relVersion, [guid]::NewGuid().ToString('N').Substring(0, 8)))
        [void][IO.Directory]::CreateDirectory($dir)
      if ($reused) {
        # a copy: what is checked below is the file that is unpacked
        $zipPath = [IO.Path]::Combine($dir, $assetName)
        try { [IO.File]::Copy($earlierZip, $zipPath) } catch {
            Write-Host ('The zip downloaded before could not be read: {0}. Nothing was installed. Run the command again.' -f $_.Exception.Message) -ForegroundColor Red
            try { [IO.Directory]::Delete($dir, $true) } catch { }
            $dir = ''; $code = 3; break
        }
      } else {
        Write-Host ('Step 3 of {0}: downloading {1} ({2}) into {3}' -f $steps, $assetName, $(if ($isPro) { 'the Pro package, from Invardia' } else { 'the public release the signed manifest names' }), $dir)
        $saveSeams = @{}
        if ($seam['Download']) {
            $dlSeam = $seam['Download']
            $saveSeams['Download'] = { param($u, $f) try { & $dlSeam $u $f; [pscustomobject]@{ Status = 200; Error = '' } } catch { [pscustomobject]@{ Status = 0; Error = "$($_.Exception.Message)" } } }.GetNewClosure()
        }
        $saved = Save-SIInvardiaUpdateFile -Result ([pscustomobject]@{ Kind = $chk.Kind; Action = 'update'; Manifest = $chk.Manifest; DownloadUrl = $chk.DownloadUrl }) -OutDir $dir -Seams $saveSeams
        if (-not $saved.Ok) {
            Write-Host ('The download cannot be used: {0}. Nothing was installed; the folder is removed. Run the command again.' -f $saved.Reason) -ForegroundColor Red
            try { [IO.Directory]::Delete($dir, $true) } catch { }
            $dir = ''; $code = 3; break
        }
        $zipPath = $saved.Path
        Write-Host ('  {0}: size and SHA-256 as the signed manifest states' -f $assetName)
      }

        # ---- check it, unpack it ----
        Write-Host ('Step {0} of {1}: checking the download' -f ($steps - 1), $steps)
        $why = Test-SILauncherZip -Path $zipPath -Version $relVersion -Size $statedSize -Sha256 $stated -AllowBuildNumber
        if ($why) {
            Write-Host ('The download cannot be used: {0}. Nothing was installed; the folder is removed. Run the command again.' -f $why) -ForegroundColor Red
            try { [IO.Directory]::Delete($dir, $true) } catch { }
            $dir = ''; $code = 3; break
        }
        Write-Host ('  {0}: not empty, opens, holds the installer, VERSION {1}, SHA-256 as the signed manifest states' -f $assetName, $relVersion)
        $unpack = [IO.Path]::Combine($dir, 'release')
        try { Expand-SILauncherZip -Path $zipPath -To $unpack } catch {
            Write-Host ('The release could not be unpacked: {0}. Nothing was installed; the folder is removed.' -f $_.Exception.Message) -ForegroundColor Red
            try { [IO.Directory]::Delete($dir, $true) } catch { }
            $dir = ''; $code = 3; break
        }
        $tree = Find-SILauncherTree -Dir $unpack
        if (-not $tree) { Write-Host 'The unpacked release holds no setup/Install-SecurityInsight.ps1. Nothing was installed; the folder is removed.' -ForegroundColor Red; try { [IO.Directory]::Delete($dir, $true) } catch { }; $dir = ''; $code = 3; break }
        $treeVersion = $relVersion
        # the edition of this copy, into the unpacked installer's one edition line (the same step for both editions)
        $why = Set-SILauncherEditionStamp -Path ([IO.Path]::Combine($tree, 'setup', 'Install-SecurityInsight.ps1')) -Edition "$script:SIInstallChannel"
        if ($why) { Write-Host ('The release''s installer cannot be set to install {0}: {1}. Nothing was installed; the folder is removed.' -f $editionName, $why) -ForegroundColor Red; try { [IO.Directory]::Delete($dir, $true) } catch { }; $dir = ''; $code = 3; break }
        # the note, so -Resume finds this folder again (a -WhatIf run writes nothing outside the temp folder)
        if (-not $WhatIfPreference) {
            try {
                $note = Read-SILauncherNote -Path $notePath
                $note[$noteKey] = [ordered]@{ path = $tree; folder = $dir; version = $relVersion; channel = "$script:SIInstallChannel"; savedUtc = [datetime]::UtcNow.ToString('o') }
                Write-SILauncherNote -Path $notePath -Note $note
            } catch { Write-Host ('(the note for -Resume could not be written: {0})' -f $_.Exception.Message) -ForegroundColor DarkGray }
            # the folder of the run before is not needed any more: removed when it is one this launcher made in the temp folder
            $oldDir = if ($resumeNote) { "$($resumeNote.folder)".Trim() } else { '' }
            if ($oldDir -and -not $KeepDownload -and [IO.Path]::GetFileName($oldDir) -match '^securityinsight-release-[0-9.]+-[0-9a-f]{8}$' -and
                [IO.Path]::GetFullPath([IO.Path]::GetDirectoryName($oldDir)).TrimEnd('\', '/') -eq [IO.Path]::GetFullPath($tempRoot).TrimEnd('\', '/') -and [IO.Directory]::Exists($oldDir)) {
                try { [IO.Directory]::Delete($oldDir, $true) } catch { }
            }
        }
    }

    # ---- run the full installer from the release, with exactly the parameters given ----
    $installer = [IO.Path]::Combine($tree, 'setup', 'Install-SecurityInsight.ps1')
    $pass = Get-SILauncherPassThrough -Bound $PSBoundParameters -Own $siOwn
    # 3.1.83: the ring Invardia has on record (Pro, no -UpdateRing) goes to the installer, so it records THAT ring (0-3,
    # ring 0 included)
    if ($null -ne $script:SILauncherRecordedRing -and -not $pass.Contains('UpdateRing')) { $pass['UpdateRing'] = [int]$script:SILauncherRecordedRing }
    Write-Host ('Step {0} of {0}: running the installer of SecurityInsight {1} ({2}) with {3} parameter(s) as given: {4}' -f $steps, $treeVersion, $editionName, $pass.Count, $installer)
    # the installer's ready lines name this file, the one the person has: said in memory only, good for this run
    # Rollback: the SIGNED record of this release says it takes the install back to an older version (the installer refuses an
    # older version without it, Assert-SIInstallNotOlder); the key exactly "rollback" and a JSON true, as the updater reads it
    $signedBack = [bool]@($chk.Manifest.PSObject.Properties | Where-Object { [string]::Equals($_.Name, 'rollback', [StringComparison]::Ordinal) -and ($_.Value -is [bool]) -and $_.Value }).Count
    $global:SI_SetupLauncherRun = @{ TenantId = $tid; StatePathGiven = [bool]"$StatePath".Trim(); Rollback = $signedBack }
    $code = [int](@(& $runInstaller $installer $pass) | Select-Object -Last 1)

    if ($code -eq 0 -and -not $KeepDownload -and "$dir".Trim()) {
        try { [IO.Directory]::Delete($dir, $true) } catch { }
        if (-not $WhatIfPreference) {
            try { $note = Read-SILauncherNote -Path $notePath; if ($note.ContainsKey($noteKey)) { [void]$note.Remove($noteKey); Write-SILauncherNote -Path $notePath -Note $note } } catch { }
        }
        Write-Host 'The downloaded release folder is removed (-KeepDownload keeps it).'
        # a command for another person names its script as ./setup/<Name>.ps1: that folder is gone now, every such script is published
        Write-Host '  Does a line above still name a command that starts with ./setup/<Name>.ps1? Get that script first, then run it with the same parameters:'
        Write-Host '    Invoke-WebRequest https://invardia.com/support/si/<Name>.ps1 -OutFile <Name>.ps1; ./<Name>.ps1 ...'
    } elseif ("$dir".Trim() -or $tree) {
        Write-Host ('Release files: {0}' -f $tree)
        if ($code -ne 0) { Write-Host '  The same command with -Resume continues from here; when a line above names a change, run that line.' -ForegroundColor Yellow }
    }
} while ($false)
} finally {
    # framework INSTALL-HANDOFF: the hand-over and a sign-in made from it end with the launcher, however it ends
    Clear-SILauncherHandoff
    # A window that had a sign-in or a subscription of its own gets it back; one that has only the settings of an app or a managed
    # identity uses those again. In any other window the person's sign-in stays, so the next setup script asks no second time.
    if ($siAzWas -and ($siAzWas['Connection'] -or $siAzWas['SubscriptionId'])) { $global:SI_AzRestState = $siAzWas }
    elseif (@('SI_SPN_AppId', 'SpnClientId', 'HighPriv_Modern_ApplicationID_Azure', 'SI_UseManagedIdentity', 'UseManagedIdentity' | Where-Object { Get-Variable -Scope Global -Name $_ -ValueOnly -ErrorAction Ignore }).Count) {
        Remove-Variable -Scope Global -Name SI_AzRestState -ErrorAction SilentlyContinue
    }
}
# the code the Pro copy wrote out for itself is not left behind (the installer runs from its own package)
if ("$codeDir".Trim() -and [IO.Directory]::Exists($codeDir)) { try { [IO.Directory]::Delete($codeDir, $true) } catch { } }
$global:LASTEXITCODE = $code
exit $code
