#Requires -Version 5.1
<#
    SecurityInsight -- BUILD AN IMAGE IN THE INSTALL'S OWN REGISTRY OVER ARM REST (#521: no az CLI). Ported from PIM4EntraPS's
    proven engine/_shared/PIM-AcrBuild.ps1 (live since 2026-09). `az acr build` never built anything locally: it packed the
    folder, uploaded it and asked the registry to build. These are the same four HTTPS calls:

        1. POST  .../registries/<acr>/listBuildSourceUploadUrl   -> { uploadUrl; relativePath }
        2. PUT   <uploadUrl>                                     -> the .tar.gz build context
        3. POST  .../registries/<acr>/scheduleRun                -> a DockerBuildRequest
        4. GET   .../registries/<acr>/runs/<runId>               -> polled until it ends

    🪤 STEP 2 IS NOT AN ARM CALL. The upload URL is a blob SAS of the ACR task service: it takes NO bearer token (the SAS is
       the credential) and it REQUIRES `x-ms-blob-type: BlockBlob`. Both mistakes fail as a 40x from a storage host that
       reads like an identity problem and is not.
    🪤 IMAGE NAMES ARE REGISTRY-RELATIVE ("si-orchestrator:v3.0.1-abc"): a name with the login server in front becomes
       <acr>.azurecr.io/<acr>.azurecr.io/... and fails only at push time, minutes in.
    🪤 'Queued', 'Started' and 'Running' all mean STILL GOING; only Succeeded / Failed / Canceled / Error / Timeout end it.
    🪤 A registry with public access Disabled refuses ACR's shared build agents -- it needs an agent pool inside its network
       (SI_UPDATER_ACR_AGENT_POOL, else the registry's first agent pool).
    The runId of scheduleRun sits at the root or under .properties depending on the version -- both are read. The ACR tasks
    API version is PINNED (2019-06-01-preview, as PIM). A failed run's log is fetched (POST runs/<id>/listLogSasUrl, the
    SAS link read without a token) and its tail printed.

    THE BUILD CONTEXT is packed here with .NET -- no tar.exe, no Python: System.Formats.Tar (PowerShell 7 / .NET 7+: the
    updater container) and, on Windows PowerShell 5.1 (the VM sync hook), a small ustar writer of this file; both gzip with
    System.IO.Compression.GZipStream. The context's .dockerignore is applied BEFORE anything leaves the machine (as
    `az acr build` did): customer files (*.custom.*, config/) are never uploaded. .git is never packed. A Dockerfile outside
    the context (the two-layer build's derived file) travels in the archive as .si-build/<name>.

    THE TAG CHECK (was `az acr repository show-tags`) reads the registry itself: the identity's ARM token is exchanged for a
    registry token (POST https://<login>/oauth2/exchange, then /oauth2/token with scope repository:<repo>:pull) and the
    manifest is asked for (HEAD /v2/<repo>/manifests/<tag>: 200 = there, 404 = not). Same right as before (AcrPull).

    Every call goes through -Rest (setup/_shared/SI-UpdateRest.ps1); tests drive a fake registry. PowerShell 5.1-compatible.
#>
# DATA-SI3-043: the install's topology (the build pool) comes from the install record only
if (-not (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue)) { $siTopoLib = [IO.Path]::Combine($PSScriptRoot, '..', '..', 'engine', '_shared', 'SI-InstallNames.ps1'); if (Test-Path -LiteralPath $siTopoLib) { . $siTopoLib } }

if (-not (Get-Command -Name Invoke-SIRestJson -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-UpdateRest.ps1')) }
# framework rule 11g: a private install's build pool is at 0 agents between builds -- scaled up just before a build on it
if (-not (Get-Command -Name Request-SIBuildPoolUp -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath ([IO.Path]::Combine($PSScriptRoot, 'SI-AcrBuildPool.ps1')))) { . ([IO.Path]::Combine($PSScriptRoot, 'SI-AcrBuildPool.ps1')) }

# functions, never $script:X: $script: is read in the script that CALLS a function, and a setup script the updater starts finds these
# functions there already, does not load this file again and would read empty values
function Get-SIAcrTasksApi { '2019-06-01-preview' }
function Get-SIAcrRegistryApi { '2023-07-01' }
if (-not ($script:SIAcrRegistryCache -is [hashtable])) { $script:SIAcrRegistryCache = @{} }

function Set-SIInstallRegistry {
    <#
        3.1.122 THE INSTALL'S REGISTRY, ONE PLACE FOR THE WHOLE UPDATE ($global:SI_InstallRegistry): name, address, id and the resource
        group it is in, written once by the step that PROVED it (Start-SIUpdater.ps1 at the start of a run; the release's
        setup\Invoke-SIContainerUpdate.ps1 Get-SIUpdateRegistryHold) and read by every step after it (Get-SIAcrRegistry,
        Get-SIUpdaterRegistry) -- no step finds a registry on its own rule. -InstallGroup: the install's own resource group, which every
        step names; -Registry: @{ Id; Name; LoginServer }. No -Registry = forgotten (a new proof starts).
    #>
    param([string]$SubscriptionId, [string]$InstallGroup, $Registry)
    $global:SI_InstallRegistry = if (-not $Registry) { $null } else {
        [pscustomobject]@{ SubscriptionId = "$SubscriptionId".Trim(); InstallGroup = "$InstallGroup".Trim(); Id = [string]$Registry.Id; Name = [string]$Registry.Name
                           ResourceGroup = $(if ([string]$Registry.Id -match '/resourceGroups/([^/]+)/') { $Matches[1] } else { "$InstallGroup".Trim() }); LoginServer = [string]$Registry.LoginServer } }
}

function Get-SIInstallRegistry {
    <# The registry Set-SIInstallRegistry keeps, when it is the one asked for (the same subscription, install group and name); else $null. #>
    param([string]$SubscriptionId, [string]$InstallGroup, [string]$AcrName)
    $g = $global:SI_InstallRegistry
    if ($g -and "$InstallGroup".Trim() -and $g.SubscriptionId -ieq "$SubscriptionId".Trim() -and $g.InstallGroup -ieq "$InstallGroup".Trim() -and $g.Name -ieq "$AcrName".Trim()) { return $g }
    $null
}

function Find-SIAcrRegistryByServer {
    <# The one registry of the subscription with exactly the address -LoginServer (an address is unique in all of Azure) and the name
       -AcrName; $null when there is none. Throws when the registries cannot be read. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$AcrName, [Parameter(Mandatory)][string]$LoginServer)
    $all = @(Get-SIRestList -Rest $Rest -Uri (Get-SIArmUri -Path ('/subscriptions/{0}/providers/Microsoft.ContainerRegistry/registries' -f $SubscriptionId) -ApiVersion (Get-SIAcrRegistryApi)) -What 'the container registries of the subscription')
    $hit = @($all | Where-Object { $_ -and $_.properties -and [string]$_.properties.loginServer -ieq $LoginServer -and [string]$_.name -ieq $AcrName })
    if ($hit.Count -ne 1) { return $null }
    [pscustomobject]@{ Id = [string]$hit[0].id; Name = [string]$hit[0].name; LoginServer = [string]$hit[0].properties.loginServer }
}

function Get-SIAcrRegistry {
    <#
        The registry -AcrName as ARM knows it: @{ Id; Name; ResourceGroup; LoginServer; PublicNetworkAccess }. With
        -ResourceGroup it is looked up ONLY there (3.1.116: the updater accepts only a registry in the install's own resource
        group -- one found elsewhere built and rolled an update after which every later update stopped). Without -ResourceGroup:
        among every registry of the subscription (as `az acr show --name`; the name is unique in all of Azure) -- only for a
        caller that does not know the group (an updater image from before 3.1.116, which passes none, and a build script run by
        hand). Cached per run. Throws when it cannot be found or read; -AllowNotFound: $null when it is not there (a read that
        fails still throws).
        3.1.122: the registry this run has proven (Set-SIInstallRegistry) is read where it is, in whatever resource group; nothing
        else is looked for outside the install's own group -- never by the name alone.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$AcrName, [string]$ResourceGroup, [switch]$AllowNotFound)
    $key = ('{0}|{1}|{2}' -f $SubscriptionId, "$ResourceGroup".Trim(), $AcrName).ToLowerInvariant()
    if ($script:SIAcrRegistryCache -is [hashtable] -and $script:SIAcrRegistryCache.ContainsKey($key)) { return $script:SIAcrRegistryCache[$key] }
    $reg = $null
    if ($ResourceGroup) {
        $given = Get-SIInstallRegistry -SubscriptionId $SubscriptionId -InstallGroup $ResourceGroup -AcrName $AcrName
        $reg = Invoke-SIRestJson -Rest $Rest -Uri (Get-SIArmUri -Path ('/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.ContainerRegistry/registries/{2}' -f $SubscriptionId, $(if ($given) { $given.ResourceGroup } else { $ResourceGroup }), $AcrName) -ApiVersion (Get-SIAcrRegistryApi)) `
                   -AllowNotFound -What ("the container registry '{0}'" -f $AcrName)
        # (one that has the name but not the address that was proven is not the install's)
        if ($reg -and $given -and $reg.properties -and [string]$reg.properties.loginServer -and [string]$reg.properties.loginServer -ine $given.LoginServer) { $reg = $null }
    }
    else {
        $all = @(Get-SIRestList -Rest $Rest -Uri (Get-SIArmUri -Path ('/subscriptions/{0}/providers/Microsoft.ContainerRegistry/registries' -f $SubscriptionId) -ApiVersion (Get-SIAcrRegistryApi)) -What 'the container registries of the subscription')
        $reg = @($all | Where-Object { $_ -and ([string]$_.name) -ieq $AcrName }) | Select-Object -First 1
    }
    if (-not $reg) {
        if ($AllowNotFound) { return $null }
        throw ("the container registry '{0}' was not found in {1} (or this identity cannot read it)" -f $AcrName, $(if ($ResourceGroup) { 'the resource group {0} of subscription {1}' -f $ResourceGroup, $SubscriptionId } else { 'subscription {0}' -f $SubscriptionId }))
    }
    $id = [string]$reg.id
    $rg = if ($id -match '/resourceGroups/([^/]+)/') { $Matches[1] } else { $ResourceGroup }
    $p = $reg.properties
    $o = [pscustomobject]@{ Id = $id; Name = [string]$reg.name; ResourceGroup = $rg
        LoginServer = $(if ($p -and $p.PSObject.Properties['loginServer']) { [string]$p.loginServer } else { ('{0}.azurecr.io' -f $AcrName.ToLowerInvariant()) })
        PublicNetworkAccess = $(if ($p -and $p.PSObject.Properties['publicNetworkAccess']) { [string]$p.publicNetworkAccess } else { '' }) }
    if (-not ($script:SIAcrRegistryCache -is [hashtable])) { $script:SIAcrRegistryCache = @{} }
    $script:SIAcrRegistryCache[$key] = $o
    $o
}

# ---- the build context ----------------------------------------------------------------------------------------------
function ConvertTo-SIDockerIgnoreRegex {
    <# PURE. One .dockerignore pattern (Go filepath.Match plus **, as Docker reads it) -> an anchored regex over '/' paths. #>
    param([Parameter(Mandatory)][string]$Pattern)
    $p = $Pattern.Trim() -replace '\\', '/'
    while ($p.StartsWith('./')) { $p = $p.Substring(2) }
    $p = $p.TrimStart('/').TrimEnd('/')
    $sb = New-Object System.Text.StringBuilder
    $i = 0
    while ($i -lt $p.Length) {
        $ch = $p[$i]
        if ($ch -eq '*') {
            if ($i + 1 -lt $p.Length -and $p[$i + 1] -eq '*') {
                if ($i + 2 -lt $p.Length -and $p[$i + 2] -eq '/') { [void]$sb.Append('(?:.*/)?'); $i += 3; continue }
                [void]$sb.Append('.*'); $i += 2; continue
            }
            [void]$sb.Append('[^/]*'); $i++; continue
        }
        if ($ch -eq '?') { [void]$sb.Append('[^/]'); $i++; continue }
        if ($ch -eq '[') {
            $j = $p.IndexOf(']', $i + 1)
            if ($j -gt $i) {
                $cls = $p.Substring($i + 1, $j - $i - 1)
                if ($cls.StartsWith('!') -or $cls.StartsWith('^')) { $cls = '^' + $cls.Substring(1) }
                [void]$sb.Append('[' + ($cls -replace '\\', '\\') + ']'); $i = $j + 1; continue
            }
        }
        [void]$sb.Append([regex]::Escape([string]$ch)); $i++
    }
    '^' + $sb.ToString() + '$'
}

function Get-SIDockerIgnoreRules {
    <# PURE. The rules of a .dockerignore text, in order: @{ Regex; Negate; Pattern }. Comments and blank lines are skipped. #>
    param([AllowEmptyString()][string]$Text)
    $rules = New-Object System.Collections.Generic.List[object]
    foreach ($l in ("$Text" -split "`r?`n")) {
        $t = $l.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $neg = $false
        if ($t.StartsWith('!')) { $neg = $true; $t = $t.Substring(1).Trim() }
        if (-not $t) { continue }
        $rules.Add([pscustomobject]@{ Regex = (ConvertTo-SIDockerIgnoreRegex -Pattern $t); Negate = $neg; Pattern = $t })
    }
    $rules.ToArray()
}

function Test-SIDockerIgnored {
    <#
        PURE. Is -RelativePath ('/' separated, from the context root) left out by -Rules? Docker's rule: a pattern matches the
        path itself or any folder above it; the LAST matching pattern decides (! = keep it).
    #>
    param([Parameter(Mandatory)][string]$RelativePath, [object[]]$Rules = @())
    $path = ($RelativePath -replace '\\', '/').TrimStart('/')
    $parts = $path.Split('/')
    $cands = New-Object System.Collections.Generic.List[string]
    for ($n = 1; $n -le $parts.Count; $n++) { $cands.Add(($parts[0..($n - 1)] -join '/')) }
    $ignored = $false
    foreach ($r in @($Rules)) {
        if (-not $r) { continue }
        $hit = $false
        foreach ($c in $cands) { if ($c -match $r.Regex) { $hit = $true; break } }
        if ($hit) { $ignored = -not $r.Negate }
    }
    $ignored
}

function Get-SIBuildContextFiles {
    <#
        The files of the build context -Path that are uploaded: everything but .git and what the context's own .dockerignore
        leaves out. Returns @(@{ Rel ('/' separated); Full }), sorted ordinally (a stable archive). -Keep: relative paths
        always packed (the Dockerfile the build names -- Docker never leaves it out either).
    #>
    param([Parameter(Mandatory)][string]$Path, [string[]]$Keep = @())
    $root = [IO.Path]::GetFullPath($Path).TrimEnd('\', '/')
    $diFile = [IO.Path]::Combine($root, '.dockerignore')
    $rules = if (Test-Path -LiteralPath $diFile) { @(Get-SIDockerIgnoreRules -Text ([IO.File]::ReadAllText($diFile))) } else { @() }
    $keepSet = @{}; foreach ($k in @($Keep)) { if ($k) { $keepSet[($k -replace '\\', '/').TrimStart('/').ToLowerInvariant()] = $true } }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($f in [IO.Directory]::EnumerateFiles($root, '*', [IO.SearchOption]::AllDirectories)) {
        $rel = $f.Substring($root.Length).TrimStart('\', '/') -replace '\\', '/'
        if ($rel -match '(^|/)\.git(/|$)') { continue }
        if (-not $keepSet.ContainsKey($rel.ToLowerInvariant()) -and $rules.Count -and (Test-SIDockerIgnored -RelativePath $rel -Rules $rules)) { continue }
        $out.Add([pscustomobject]@{ Rel = $rel; Full = $f })
    }
    $arr = $out.ToArray()
    [Array]::Sort($arr, [System.Collections.Generic.Comparer[object]]::Create([Comparison[object]] { param($a, $b) [string]::CompareOrdinal($a.Rel, $b.Rel) }))
    $arr
}

function Write-SIUstarEntry {
    <# One regular file into a ustar stream (a GNU long-name entry first when the name does not fit). 5.1 fallback writer. #>
    param([Parameter(Mandatory)][System.IO.Stream]$Stream, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Data, [char]$Type = '0')
    $enc = [System.Text.Encoding]::UTF8
    $nb = $enc.GetBytes($Name)
    $prefix = [byte[]]@(); $short = $nb
    if ($nb.Length -gt 100) {
        $cut = -1
        for ($i = [Math]::Min($nb.Length - 1, 155); $i -gt 0; $i--) { if ($nb[$i] -eq 47 -and ($nb.Length - $i - 1) -le 100 -and ($nb.Length - $i - 1) -gt 0) { $cut = $i; break } }
        if ($cut -gt 0) { $prefix = $nb[0..($cut - 1)]; $short = $nb[($cut + 1)..($nb.Length - 1)] }
        else {
            # GNU long name: a '././@LongLink' entry of type L carries the full name
            Write-SIUstarEntry -Stream $Stream -Name '././@LongLink' -Data ([byte[]]($nb + [byte[]]@(0))) -Type 'L'
            $short = $nb[0..99]
        }
    }
    $h = New-Object byte[] 512
    [Array]::Copy([byte[]]$short, 0, $h, 0, [Math]::Min(100, $short.Length))
    $oct = { param([long]$v, [int]$len) $s = [Convert]::ToString($v, 8).PadLeft($len - 1, '0') + [char]0; $enc.GetBytes($s) }
    [Array]::Copy((& $oct 420 8), 0, $h, 100, 8)          # mode 0644
    [Array]::Copy((& $oct 0 8), 0, $h, 108, 8)            # uid
    [Array]::Copy((& $oct 0 8), 0, $h, 116, 8)            # gid
    [Array]::Copy((& $oct $Data.Length 12), 0, $h, 124, 12)
    [Array]::Copy((& $oct 1577836800 12), 0, $h, 136, 12) # mtime: fixed (a stable archive)
    for ($i = 148; $i -lt 156; $i++) { $h[$i] = 32 }      # checksum field = spaces while summing
    $h[156] = [byte][char]$Type
    [Array]::Copy($enc.GetBytes("ustar`0"), 0, $h, 257, 6)
    $h[263] = 48; $h[264] = 48                             # version '00'
    if ($prefix.Length) { [Array]::Copy([byte[]]$prefix, 0, $h, 345, [Math]::Min(155, $prefix.Length)) }
    $sum = 0; foreach ($b in $h) { $sum += $b }
    $cs = $enc.GetBytes(([Convert]::ToString($sum, 8).PadLeft(6, '0') + [char]0 + ' '))
    [Array]::Copy($cs, 0, $h, 148, 8)
    $Stream.Write($h, 0, 512)
    if ($Data.Length) { $Stream.Write($Data, 0, $Data.Length) }
    $pad = (512 - ($Data.Length % 512)) % 512
    if ($pad) { $Stream.Write((New-Object byte[] $pad), 0, $pad) }
}

function New-SIBuildContextArchive {
    <#
        Packs the build context -Path (Get-SIBuildContextFiles) plus -Extra (@{ '<relative name>' = '<file>' }) into the
        .tar.gz -OutFile. -Format: Auto (System.Formats.Tar when .NET has it, else the ustar writer) | Ustar. Returns
        @{ Path; Files; Bytes; Writer }.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$OutFile, [hashtable]$Extra = @{}, [string[]]$Keep = @(),
          [ValidateSet('Auto', 'Ustar')][string]$Format = 'Auto')
    $files = New-Object System.Collections.Generic.List[object]
    foreach ($f in @(Get-SIBuildContextFiles -Path $Path -Keep $Keep)) { $files.Add($f) }
    foreach ($k in @($Extra.Keys | Sort-Object)) { $files.Add([pscustomobject]@{ Rel = ([string]$k -replace '\\', '/').TrimStart('/'); Full = [string]$Extra[$k] }) }
    $useNet = ($Format -eq 'Auto') -and [bool]('System.Formats.Tar.TarWriter' -as [type])
    $fs = [IO.File]::Create($OutFile)
    try {
        $gz = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionLevel]::Optimal, $true)
        try {
            if ($useNet) {
                $tw = New-Object System.Formats.Tar.TarWriter($gz, [System.Formats.Tar.TarEntryFormat]::Pax, $true)
                try {
                    foreach ($f in $files) {
                        $e = New-Object System.Formats.Tar.PaxTarEntry([System.Formats.Tar.TarEntryType]::RegularFile, $f.Rel)
                        $e.Mode = [System.IO.UnixFileMode]420
                        $e.ModificationTime = [DateTimeOffset]::FromUnixTimeSeconds(1577836800)
                        $src = [IO.File]::OpenRead($f.Full)
                        try { $e.DataStream = $src; $tw.WriteEntry($e) } finally { $src.Dispose() }
                    }
                } finally { $tw.Dispose() }
            } else {
                foreach ($f in $files) { Write-SIUstarEntry -Stream $gz -Name $f.Rel -Data ([IO.File]::ReadAllBytes($f.Full)) }
                $gz.Write((New-Object byte[] 1024), 0, 1024)   # two empty blocks end the archive
            }
        } finally { $gz.Dispose() }
    } finally { $fs.Dispose() }
    [pscustomobject]@{ Path = $OutFile; Files = @($files | ForEach-Object { $_.Rel }); Bytes = (Get-Item -LiteralPath $OutFile).Length; Writer = $(if ($useNet) { 'System.Formats.Tar' } else { 'ustar' }) }
}

# ---- the four calls -------------------------------------------------------------------------------------------------
function ConvertTo-SIAcrRelativeImage {
    <# PURE. 'reg.azurecr.io/si-x:1' -> 'si-x:1' (a registry-relative name is what scheduleRun takes). #>
    param([Parameter(Mandatory)][string]$Image, [string]$LoginServer = '')
    $i = $Image.Trim()
    if ($LoginServer -and $i.ToLowerInvariant().StartsWith($LoginServer.ToLowerInvariant() + '/')) { return $i.Substring($LoginServer.Length + 1) }
    if ($i -match '^[^/]+\.azurecr\.io/(.+)$') { return $Matches[1] }
    $i
}

function New-SIAcrDockerBuildRequest {
    <# PURE. The scheduleRun body: a DockerBuildRequest, Linux / amd64, push on, cache allowed, the image registry-relative. #>
    param([Parameter(Mandatory)][string]$SourceLocation, [Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)][string]$DockerfilePath,
          [string]$LoginServer = '', [int]$TimeoutSeconds = 3600, [string]$AgentPoolName = '')
    $b = [ordered]@{
        type           = 'DockerBuildRequest'
        isPushEnabled  = $true
        noCache        = $false
        dockerFilePath = ($DockerfilePath -replace '\\', '/')
        imageNames     = @(ConvertTo-SIAcrRelativeImage -Image $Image -LoginServer $LoginServer)
        sourceLocation = $SourceLocation
        platform       = [ordered]@{ os = 'Linux'; architecture = 'amd64' }
        timeout        = $TimeoutSeconds
    }
    if ("$AgentPoolName".Trim()) { $b['agentPoolName'] = "$AgentPoolName".Trim() }
    $b
}

function Get-SIAcrRunId {
    <# PURE. scheduleRun's run id: at the root or under .properties, depending on the API version. #>
    param($Run)
    if (-not $Run) { return '' }
    $id = ''
    if ($Run.PSObject.Properties['runId']) { $id = "$($Run.runId)".Trim() }
    if (-not $id -and $Run.PSObject.Properties['properties'] -and $Run.properties -and $Run.properties.PSObject.Properties['runId']) { $id = "$($Run.properties.runId)".Trim() }
    $id
}

function Resolve-SIAcrAgentPool {
    <#
        The agent pool a build runs on: the install record's acrAgentPool (DATA-SI3-043; or $global:SI_Bootstrap_AcrAgentPool) when set; else, for a
        registry with public access Disabled (the shared agents are refused there), its first agent pool; else '' (shared).
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)]$Registry)
    $set = "$($(if (Get-Command -Name Get-SIInstallTopology -ErrorAction SilentlyContinue) { Get-SIInstallTopology -Key acrAgentPool }))".Trim()   # DATA-SI3-043: the install record
    if (-not $set) { $set = "$(Get-Variable -Name SI_Bootstrap_AcrAgentPool -Scope Global -ValueOnly -ErrorAction Ignore)".Trim() }
    if ($set) { return $set }
    if ([string]$Registry.PublicNetworkAccess -ine 'Disabled') { return '' }
    try {
        $pools = @(Get-SIRestList -Rest $Rest -Uri (Get-SIArmUri -Path ($Registry.Id + '/agentPools') -ApiVersion (Get-SIAcrTasksApi)) -What 'the registry''s agent pools')
        $p = @($pools | Where-Object { $_ }) | Select-Object -First 1
        if ($p) { return [string]$p.name }
    } catch { }
    ''
}

function Send-SIAcrBuildContext {
    <# PUT the .tar.gz to the upload SAS. NO bearer token (Resource ''), `x-ms-blob-type: BlockBlob` mandatory. Returns the bytes sent. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$UploadUrl, [Parameter(Mandatory)][string]$Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    $r = & $Rest 'PUT' $UploadUrl $bytes '' @{ 'x-ms-blob-type' = 'BlockBlob'; 'Content-Type' = 'application/octet-stream' }
    if ([int]$r.Status -lt 200 -or [int]$r.Status -ge 300) { throw ('the build context upload failed: {0}' -f (Format-SIRestFailure -Response $r)) }
    $bytes.Length
}

function Invoke-SIAcrQueueBuild {
    <#
        Packs -ContextPath, uploads it and SCHEDULES the build of -Image (registry-relative) from -DockerfilePath (relative to the
        context, or a file outside it -- then packed as .si-build/<name>). Does not wait. Returns @{ RunId; Image; Bytes; Files;
        Writer; Registry }. Throws when a call fails.
        Framework rule 11g: a build on an agent pool asks for the pool's scale-up FIRST (Request-SIBuildPoolUp, inside the
        build-pool session the caller holds -- it scales the pool back to 0 when its builds are done); a pool that cannot be
        scaled up stops the build here (it would wait in the queue for agents that never come).
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$AcrName,
          [Parameter(Mandatory)][string]$ContextPath, [Parameter(Mandatory)][string]$Image, [Parameter(Mandatory)][string]$DockerfilePath,
          [string]$ResourceGroup, [int]$TimeoutSeconds = 3600, [string]$WorkDir,
          # framework installer rule 11b: a private install's builds run on its agent pool in the network from the FIRST build
          [string]$AgentPoolName = '', [scriptblock]$Say = { param($t) Write-Host $t })
    $reg = Get-SIAcrRegistry -Rest $Rest -SubscriptionId $SubscriptionId -AcrName $AcrName -ResourceGroup $ResourceGroup
    $pool = if ("$AgentPoolName".Trim()) { "$AgentPoolName".Trim() } else { Resolve-SIAcrAgentPool -Rest $Rest -Registry $reg }
    if ($pool -and (Get-Command -Name Request-SIBuildPoolUp -ErrorAction SilentlyContinue)) {
        $up = Request-SIBuildPoolUp -Rest $Rest -RegistryId ([string]$reg.Id) -Pool $pool
        if ($up.Line) { try { & $Say $up.Line } catch { } }
        if (-not $up.Ok) { throw $up.Line }
    }
    $ctx = [IO.Path]::GetFullPath($ContextPath).TrimEnd('\', '/')
    $extra = @{}; $dfRel = ($DockerfilePath -replace '\\', '/')
    $dfFull = if ([IO.Path]::IsPathRooted($DockerfilePath)) { [IO.Path]::GetFullPath($DockerfilePath) } else { [IO.Path]::GetFullPath([IO.Path]::Combine($ctx, $DockerfilePath)) }
    $inside = $dfFull.StartsWith($ctx + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)
    if (-not $inside) { $dfRel = '.si-build/' + [IO.Path]::GetFileName($dfFull); $extra[$dfRel] = $dfFull }
    else { $dfRel = $dfFull.Substring($ctx.Length + 1) -replace '\\', '/' }
    $own = -not $WorkDir
    if ($own) { $WorkDir = Join-Path ([IO.Path]::GetTempPath()) ('si-acr-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
    New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
    try {
        $tgz = Join-Path $WorkDir 'context.tar.gz'
        $pack = New-SIBuildContextArchive -Path $ctx -OutFile $tgz -Extra $extra -Keep @($dfRel)
        $slot = Invoke-SIRestJson -Rest $Rest -Method POST -Uri (Get-SIArmUri -Path ($reg.Id + '/listBuildSourceUploadUrl') -ApiVersion (Get-SIAcrTasksApi)) -What 'the build upload slot'
        if (-not $slot -or -not "$($slot.uploadUrl)".Trim()) { throw ("registry '{0}' returned no upload URL" -f $AcrName) }
        $bytes = Send-SIAcrBuildContext -Rest $Rest -UploadUrl ([string]$slot.uploadUrl) -Path $tgz
        $body = New-SIAcrDockerBuildRequest -SourceLocation ([string]$slot.relativePath) -Image $Image -DockerfilePath $dfRel -LoginServer $reg.LoginServer -TimeoutSeconds $TimeoutSeconds -AgentPoolName $pool
        $run = Invoke-SIRestJson -Rest $Rest -Method POST -Uri (Get-SIArmUri -Path ($reg.Id + '/scheduleRun') -ApiVersion (Get-SIAcrTasksApi)) -Body (ConvertTo-Json -InputObject $body -Depth 10 -Compress) -What ('the build of {0}' -f $Image)
        if ($pool -and (Get-Command -Name Add-SIBuildPoolRun -ErrorAction SilentlyContinue)) { Add-SIBuildPoolRun -RunId (Get-SIAcrRunId -Run $run) }
        [pscustomobject]@{ RunId = (Get-SIAcrRunId -Run $run); Image = $body.imageNames[0]; Bytes = $bytes; Files = @($pack.Files).Count; Writer = $pack.Writer; Registry = $reg }
    } finally { if ($own) { Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction SilentlyContinue } }
}

function Get-SIAcrRunStatus {
    <# The status of run -RunId ('' when it cannot be read -- the caller polls again). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)]$Registry, [Parameter(Mandatory)][string]$RunId)
    try {
        $r = Invoke-SIRestJson -Rest $Rest -Uri (Get-SIArmUri -Path ($Registry.Id + '/runs/' + $RunId) -ApiVersion (Get-SIAcrTasksApi)) -What ('build run {0}' -f $RunId)
        $s = ''
        if ($r -and $r.PSObject.Properties['properties'] -and $r.properties) { $s = "$($r.properties.status)".Trim() }
        if (-not $s -and $r -and $r.PSObject.Properties['status']) { $s = "$($r.status)".Trim() }
        # still waiting for an agent: the pool is shared, it may have been set to 0 meanwhile
        if ($s -eq 'Queued' -and (Get-Command -Name Confirm-SIBuildPoolUp -ErrorAction SilentlyContinue)) { $null = Confirm-SIBuildPoolUp }
        $s
    } catch { '' }
}

function Get-SIAcrRunLogTail {
    <# The last -Lines lines of a run's log (POST runs/<id>/listLogSasUrl, then the SAS link read WITHOUT a token). @() when unreadable. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)]$Registry, [Parameter(Mandatory)][string]$RunId, [int]$Lines = 30)
    try {
        $l = Invoke-SIRestJson -Rest $Rest -Method POST -Uri (Get-SIArmUri -Path ($Registry.Id + '/runs/' + $RunId + '/listLogSasUrl') -ApiVersion (Get-SIAcrTasksApi)) -What ('the log link of run {0}' -f $RunId)
        $link = if ($l -and $l.PSObject.Properties['logLink']) { [string]$l.logLink } else { '' }
        if (-not $link) { return @() }
        $t = & $Rest 'GET' $link $null '' @{ Accept = 'text/plain' }
        if ([int]$t.Status -lt 200 -or [int]$t.Status -ge 300) { return @() }
        $all = @(("$($t.Body)" -split "`r?`n") | Where-Object { "$_".Trim() })
        if ($all.Count -le $Lines) { return $all }
        @($all[($all.Count - $Lines)..($all.Count - 1)])
    } catch { @() }
}

function Find-SIAcrRunId {
    <# The newest run of the registry whose output images name -Image (repo:tag); '' when none. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)]$Registry, [Parameter(Mandatory)][string]$Image)
    $img = ConvertTo-SIAcrRelativeImage -Image $Image -LoginServer $Registry.LoginServer
    $repo = ($img -split ':')[0]; $tag = ($img -split ':')[-1]
    try {
        $runs = @(Invoke-SIRestJson -Rest $Rest -Uri ((Get-SIArmUri -Path ($Registry.Id + '/runs') -ApiVersion (Get-SIAcrTasksApi)) + '&$top=10') -What 'the registry''s runs').value
        foreach ($r in @($runs)) {
            if (-not $r) { continue }
            $p = if ($r.PSObject.Properties['properties']) { $r.properties } else { $r }
            foreach ($o in @($p.outputImages)) { if ($o -and "$($o.repository)" -eq $repo -and "$($o.tag)" -eq $tag) { return [string]$p.runId } }
        }
    } catch { }
    ''
}

# ---- the tag check: the registry's own data plane -------------------------------------------------------------------
function Get-SIAcrPullToken {
    <#
        A registry token for -Repo: the identity's ARM token (-Token { param($Resource) }) exchanged at https://<login>/oauth2/exchange
        for a refresh token, then /oauth2/token with scope repository:<repo>:pull. Throws when either step is refused.
    #>
    # -ExpectedLoginServer (A-H1): the registry the caller verified through ARM (the install's own) -- any other host is refused
    # BEFORE a token is made. Every host must be an Azure Container Registry (<name>.azurecr.io): the identity's ARM token is
    # never sent anywhere else, whatever a job or a record names. SI v3 runs in the Azure PUBLIC cloud only (owner decision,
    # review L-e), so a sovereign cloud's registry host is refused here on purpose.
    # -Access: what the registry token is for -- the default pull, or pull,metadata_read (an image's tags); never more
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$Repo, [scriptblock]$Token, [string]$ExpectedLoginServer = '',
          [ValidateSet('pull', 'pull,metadata_read')][string]$Access = 'pull')
    if ($LoginServer -cnotmatch '^[a-z0-9]+\.azurecr\.io$') { throw ('the registry host {0} is not an Azure Container Registry (<name>.azurecr.io) -- no token is sent to it' -f ($LoginServer -replace '[^\w.:-]', '?')) }
    if ("$ExpectedLoginServer".Trim() -and $LoginServer -cne "$ExpectedLoginServer".Trim().ToLowerInvariant()) { throw ('the registry host {0} is not the install''s own registry -- no token is sent to it' -f $LoginServer) }
    if (-not $Token) { $Token = { param($Resource) Get-SIAzureToken -Resource $Resource } }
    $aad = [string](& $Token 'https://management.azure.com/')
    if (-not $aad) { throw 'no access token for the registry exchange' }
    $form = @{ 'Content-Type' = 'application/x-www-form-urlencoded' }
    $ex = & $Rest 'POST' ('https://{0}/oauth2/exchange' -f $LoginServer) ('grant_type=access_token&service={0}&access_token={1}' -f [uri]::EscapeDataString($LoginServer), [uri]::EscapeDataString($aad)) '' $form
    if ([int]$ex.Status -lt 200 -or [int]$ex.Status -ge 300) { throw ('the registry refused the token exchange: {0}' -f (Format-SIRestFailure -Response $ex)) }
    $refresh = [string](("$($ex.Body)" | ConvertFrom-Json).refresh_token)
    $tk = & $Rest 'POST' ('https://{0}/oauth2/token' -f $LoginServer) ('grant_type=refresh_token&service={0}&scope={1}&refresh_token={2}' -f [uri]::EscapeDataString($LoginServer), [uri]::EscapeDataString(('repository:{0}:{1}' -f $Repo, $Access)), [uri]::EscapeDataString($refresh)) '' $form
    if ([int]$tk.Status -lt 200 -or [int]$tk.Status -ge 300) { throw ('the registry refused a pull token for {0}: {1}' -f $Repo, (Format-SIRestFailure -Response $tk)) }
    [string](("$($tk.Body)" | ConvertFrom-Json).access_token)
}

function Test-SIAcrManifest {
    <# Is <login>/<repo>:<tag> in the registry? HEAD /v2/<repo>/manifests/<tag>: 200 $true, 404 $false; anything else THROWS. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Tag, [scriptblock]$Token)
    $bearer = Get-SIAcrPullToken -Rest $Rest -LoginServer $LoginServer -Repo $Repo -Token $Token
    $acc = 'application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json'
    $r = & $Rest 'HEAD' ('https://{0}/v2/{1}/manifests/{2}' -f $LoginServer, $Repo, $Tag) $null '' @{ Authorization = ('Bearer ' + $bearer); Accept = $acc }
    if ([int]$r.Status -ge 200 -and [int]$r.Status -lt 300) { return $true }
    if ([int]$r.Status -eq 404) { return $false }
    throw ('the registry could not say whether {0}:{1} exists: {2}' -f $Repo, $Tag, (Format-SIRestFailure -Response $r))
}

function Get-SIAcrManifestDigest {
    <# SEC-LANE-1: the digest the registry gives <login>/<repo>:<tag> (HEAD /v2/<repo>/manifests/<tag>, its Docker-Content-Digest),
       lower case 'sha256:<64 hex>'. '' when the tag is not there; anything else that is not an answer THROWS. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Tag, [scriptblock]$Token, [string]$ExpectedLoginServer = '')
    $bearer = Get-SIAcrPullToken -Rest $Rest -LoginServer $LoginServer -Repo $Repo -Token $Token -ExpectedLoginServer $ExpectedLoginServer
    $acc = 'application/vnd.docker.distribution.manifest.v2+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.oci.image.index.v1+json'
    $r = & $Rest 'HEAD' ('https://{0}/v2/{1}/manifests/{2}' -f $LoginServer, $Repo, $Tag) $null '' @{ Authorization = ('Bearer ' + $bearer); Accept = $acc }
    if ([int]$r.Status -eq 404) { return '' }
    if ([int]$r.Status -lt 200 -or [int]$r.Status -ge 300) { throw ('the registry could not give the digest of {0}:{1}: {2}' -f $Repo, $Tag, (Format-SIRestFailure -Response $r)) }
    $d = ''
    $h = $r.Headers
    if ($h) {
        $keys = if ($h -is [System.Collections.IDictionary]) { @($h.Keys) } else { @($h.PSObject.Properties | ForEach-Object { $_.Name }) }
        foreach ($k in $keys) { if ("$k" -ieq 'Docker-Content-Digest') { $v = if ($h -is [System.Collections.IDictionary]) { $h[$k] } else { $h.$k }; if ($v -is [array]) { $v = $v[0] }; $d = "$v".Trim().ToLowerInvariant() } }
    }
    if ($d -notmatch '^sha256:[0-9a-f]{64}$') { throw ('the registry gave no digest for {0}:{1}' -f $Repo, $Tag) }
    $d
}

# ---- an image the shared image update put on ---------------------------------------------------------------------------
function Get-SIAcrDigestTags {
    <#
        The tags <login>/<repo>@<-Digest> carries in the registry: the registry's own manifest list (the one the image clean-up
        reads: /acr/v1/<repo>/_manifests, page by page), with a pull + metadata_read token. Returns @{ Found; Tags }. THROWS when
        the registry does not answer. Who may PUSH to the registry decides a tag there -- not who may change a job.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$LoginServer, [Parameter(Mandatory)][string]$Repo, [Parameter(Mandatory)][string]$Digest,
          [scriptblock]$Token, [string]$ExpectedLoginServer = '')
    if ($Digest -cnotmatch '^sha256:[0-9a-f]{64}$') { throw 'not an image digest' }
    $b = Get-SIAcrPullToken -Rest $Rest -LoginServer $LoginServer -Repo $Repo -Token $Token -ExpectedLoginServer $ExpectedLoginServer -Access 'pull,metadata_read'
    $url = 'https://{0}/acr/v1/{1}/_manifests?n=1000' -f $LoginServer, $Repo
    for ($p = 0; $url -and $p -lt 50; $p++) {
        $r = & $Rest 'GET' $url $null '' @{ Authorization = ('Bearer ' + $b); Accept = 'application/json' }
        if ([int]$r.Status -eq 404) { return [pscustomobject]@{ Found = $false; Tags = @() } }
        if ([int]$r.Status -lt 200 -or [int]$r.Status -ge 300) { throw ('the registry could not list the images of {0}: {1}' -f $Repo, (Format-SIRestFailure -Response $r)) }
        $j = $null; if ("$($r.Body)".Trim()) { $j = "$($r.Body)" | ConvertFrom-Json }
        foreach ($m in @(if ($j -and $j.PSObject.Properties['manifests']) { $j.manifests })) {
            if ($m -and ([string]$m.digest) -ceq $Digest) { return [pscustomobject]@{ Found = $true; Tags = @(@(if ($m.PSObject.Properties['tags']) { $m.tags }) | Where-Object { "$_" } | ForEach-Object { [string]$_ }) } }
        }
        $url = ''
        $lk = $null; try { if ($r.Headers) { $lk = $r.Headers['Link'] } } catch { $lk = $null }
        if (((@($lk) | Where-Object { $_ }) -join ',') -match '<([^>]+)>\s*;\s*rel="?next"?') { $nx = $Matches[1]; $url = if ($nx -match '^https://') { $nx } else { 'https://{0}{1}' -f $LoginServer, $nx } }
        if ($url -and -not $url.StartsWith(('https://{0}/' -f $LoginServer), [StringComparison]::OrdinalIgnoreCase)) { throw 'the registry''s image list points outside the registry' }
    }
    if ($url) { throw 'the registry''s image list did not end' }
    [pscustomobject]@{ Found = $false; Tags = @() }
}

function Get-SISharedImageState {
    <#
        Is the image -Resource (a job or app, ARM shape) runs ONE INVARDIA'S SHARED IMAGE UPDATE PUT THERE for the SecurityInsight
        version -CodeVersion -- so a step that keeps the resource right keeps THAT image, and reports no change? Accepted only when
          1. the resource is as the shared update leaves it (Test-SISharedImageMark: -Repo of the install's own registry, by digest,
             IU_IMAGE_DIGEST = that digest);
          2. THE REGISTRY says what the digest is: it carries the shared update's own build tag '<CodeVersion>-iu<set>' -- or the
             way-back tag 'iuprev-<this resource>' (the image it ran before an update that was taken back; then the resource's own
             invardia-code-version must be -CodeVersion). The job's and the resource's tags alone never accept an image;
          3. -BaseCheck { param($Image) } -> @{ Known; Ok; Why } (when given): the image does not sit on a Microsoft base outside
             Invardia's signed set. Not readable this run = said in Why, 1 and 2 decide.
        Only the image and IU_IMAGE_DIGEST are judged here: every other difference stays the caller's finding.
        -Cache: the registry's answers of this run, by digest. Returns @{ Ok; Known ($false = the registry was not read); Image;
        Digest; Kind (build | previous | ''); Why }. Never throws.
    #>
    param([AllowNull()]$Resource, [AllowEmptyString()][string]$LoginServer, [Parameter(Mandatory)][string]$Repo, [AllowEmptyString()][string]$CodeVersion,
          [scriptblock]$Rest, [scriptblock]$Token, [scriptblock]$TagsOf, [scriptblock]$BaseCheck, [hashtable]$Cache = @{})
    $out = { param($ok, $known, $kind, $why, $m) [pscustomobject]@{ Ok = [bool]$ok; Known = [bool]$known; Kind = $kind; Image = $(if ($m) { $m.Image } else { '' }); Digest = $(if ($m) { $m.Digest } else { '' }); Why = [string]$why } }
    $v = "$CodeVersion".Trim()
    if (-not "$LoginServer".Trim()) { return (& $out $false $true '' 'the install''s registry is not known' $null) }
    if ($v -notmatch '^\d+\.\d+\.\d+(\.\d+)?$') { return (& $out $false $true '' 'the version the install runs is not known' $null) }
    $login = $LoginServer.Trim().ToLowerInvariant()
    $m = Test-SISharedImageMark -Resource $Resource -LoginServer $login -Repo $Repo
    if (-not $m.Ok) { return (& $out $false $true '' $m.Why $null) }
    $key = '{0}@{1}' -f $Repo, $m.Digest
    if (-not $Cache.ContainsKey($key)) {
        try { $Cache[$key] = if ($TagsOf) { & $TagsOf $Repo $m.Digest } else { Get-SIAcrDigestTags -Rest $Rest -LoginServer $login -Repo $Repo -Digest $m.Digest -Token $Token -ExpectedLoginServer $login } }
        catch { return (& $out $false $false '' ('the registry could not say which image it is ({0})' -f (("$($_.Exception.Message)") -split "`n")[0]) $m) }
    }
    $t = $Cache[$key]
    if (-not $t -or -not $t.Found) { return (& $out $false $true '' 'the install''s registry does not hold the image it names' $m) }
    $kind = ''
    if (@($t.Tags | Where-Object { [string]$_ -cmatch ('^' + [regex]::Escape($v) + '-iu\d+$') }).Count) { $kind = 'build' }
    elseif (@($t.Tags) -ccontains ('iuprev-' + [string]$Resource.name) -and (Get-SIResourceTag -Resource $Resource -Name (Get-SIImageMarkNames).Code) -ceq $v) { $kind = 'previous' }
    if (-not $kind) { return (& $out $false $true '' ('the registry does not name it as the shared image update''s build of {0}' -f $v) $m) }
    if ($BaseCheck) {
        $b = $null; try { $b = & $BaseCheck $m.Image } catch { $b = $null }
        if ($b -and $b.Known -and -not $b.Ok) { return (& $out $false $true '' ('it is not built on a Microsoft base of Invardia''s signed set ({0})' -f $b.Why) $m) }
        if (-not $b -or -not $b.Known) { return (& $out $true $true $kind ('its Microsoft base could not be read this run{0}' -f $(if ($b -and $b.Why) { " ($($b.Why))" } else { '' })) $m) }
    }
    & $out $true $true $kind '' $m
}
