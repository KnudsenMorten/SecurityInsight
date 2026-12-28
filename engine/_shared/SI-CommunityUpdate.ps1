#Requires -Version 5.1
<#
    SecurityInsight Community -- THE SIGNED RELEASE CHECKS (framework UPDATE-1, SI #270).

    A Community install updates from Invardia's signed Community channel, per RING. Its UPDATER JOB in Azure
    (container/updater/_shared/SI-UpdaterCommunity.ps1) reads the manifest of the install's ring, and uses the checks here:
      * Test-SICommunityChannelEntry -- RS256 over the base64-DECODED manifest bytes against the EMBEDDED trusted keys
        (engine/_shared/InvardiaUpdate.verify.ps1, byte-identical to the framework verifier): product securityinsight, kind
        community, a ring the manifest names IS this install's ring; the same MAJOR version; no replay (the sequence is not
        lower than the one applied); manualStep / minFromVersion HOLD with the reason; the download link is https.
      * Expand-SICommunityArchive -- the release zip is the signed one (zip, the signed size AND the signed SHA-256).
      * Test-SICommunityReleasePayload -- the publisher's check of a release's payload (setup/Publish-SICommunityRelease.ps1).

    DATA-SI3-B007: the SERVER (VM) update route -- this file applying a release to a folder, pausing the scheduled tasks,
    its own state folder and a ring read from a settings file -- is gone. The file name stays: the updater image
    and every published release carry it ($script:SICommunityUpdateClientFiles).

    🔒 Nothing here runs git, and nothing here trusts a key it did not ship with. PS 5.1 safe.#>

# NO Set-StrictMode HERE -- a dot-sourced file that sets it leaks into the caller's scope.

. ([IO.Path]::Combine($PSScriptRoot, 'InvardiaUpdate.verify.ps1'))
# The ONE trust list (UPDATE-1.2): the keys embedded in the framework verifier -- captured here, passed explicitly.
$script:SICommunityTrustedKeys = @($script:InvardiaUpdateTrustedKeys)

$script:SICommunityUpdateProduct        = 'securityinsight'
$script:SICommunityUpdateKind           = 'community'
# Invardia's Community route (rings 0-3, the same rings as Pro: framework PRO-COMMUNITY-SAME); the signed manifest names the
# archive, which must be an https link
$script:SICommunityUpdateDownloadPrefix = 'https://'
$script:SICommunityUpdateRings          = @(0, 1, 2, 3)
# The files that carry the update itself: a release without them would strand every install that takes it.
$script:SICommunityUpdateClientFiles    = @('engine/_shared/SI-CommunityUpdate.ps1', 'engine/_shared/InvardiaUpdate.verify.ps1')

# =====================================================================================================================
#  Pure helpers
# =====================================================================================================================
function ConvertTo-SICommunityRelPath {
    <# PURE. A relative path in one form: forward slashes, no leading slash. #>
    param([AllowEmptyString()][string]$Path)
    "$Path".Replace('\', '/').TrimStart('/')
}

function Test-SICommunityCustomerPath {
    <#
        PURE. TRUE for a path the CUSTOMER owns -- never written, replaced, removed or backed up by an update:
        any *.custom.* file (a shipped *.custom.sample.* is the product's), the run output folders (logs, output, data,
        staging), the git folder, this client's own state, and config\asset-tagging.config.json.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$RelPath)
    $p = ConvertTo-SICommunityRelPath $RelPath
    if (-not $p) { return $true }
    $parts = @($p -split '/')
    $first = $parts[0].ToLowerInvariant()
    if (@('.git', '.si-update', 'logs', 'output', 'data', 'staging') -contains $first) { return $true }
    $leaf = $parts[-1]
    if ($leaf -match '(?i)\.custom\.' -and $leaf -notmatch '(?i)\.custom\.sample\.') { return $true }
    if ($leaf -match '(?i)\.corrupted$') { return $true }
    if ($p -ieq 'config/asset-tagging.config.json') { return $true }
    $false
}

function Test-SICommunityMajorVersion {
    <# PURE. '' when the release has the installed MAJOR version, else the reason (owner 2026-10-28: no update ever crosses a
       major version; an installed version that cannot be read fails closed). #>
    param([AllowEmptyString()][AllowNull()][string]$Installed, [AllowEmptyString()][AllowNull()][string]$Release)
    $maj = { param($v) $m = [regex]::Match("$v".Trim(), '^v?(\d+)\.'); if ($m.Success) { [int]$m.Groups[1].Value } else { -1 } }
    $i = & $maj $Installed; $r = & $maj $Release
    if ($r -lt 0) { return ("the release names no readable version ('{0}')" -f $Release) }
    if ($i -lt 0) { return ("the installed version cannot be read ('{0}'), so a release of another major version cannot be ruled out" -f $Installed) }
    if ($i -ne $r) { return ("the release is SecurityInsight {0}, another major version than the installed {1} -- a new major version is installed beside the old one, never as an update" -f $Release, $Installed) }
    ''
}

function ConvertTo-SICommunityVersionText {
    <# PURE. #1677: the numeric release a version text names ('3.1.90', 'v3.1.90', '3.1.90-dev' -> '3.1.90'); '' when it names
       none. A suffix never makes a version read LOWER than its number. #>
    param([AllowNull()][AllowEmptyString()][string]$Version)
    $m = [regex]::Match("$Version".Trim(), '^v?([0-9]{1,12}(?:\.[0-9]{1,12}){1,5})(?![0-9.])')
    if ($m.Success) { $m.Groups[1].Value } else { '' }
}

function Get-SICommunityRunningVersion {
    param([Parameter(Mandatory)][string]$Root)
    $f = [IO.Path]::Combine($Root, 'VERSION')
    if (-not (Test-Path -LiteralPath $f)) { return '' }
    "$([IO.File]::ReadAllText($f))".Trim().TrimStart([char]0xFEFF)
}

function Test-SICommunityReleasePayload {
    <#
        PURE over a folder. Would the update clients take this extracted release (-PayloadRoot) as -Version? Its VERSION is
        -Version and it carries every file in -RequiredFiles (relative, '/'; default: the update client's own files). The
        same rules the container updater applies after the download; the publisher
        checks the public zip with them before Invardia registers it. Returns @{ Ok; Version; Missing; Reason }.
    #>
    param([Parameter(Mandatory)][string]$PayloadRoot, [Parameter(Mandatory)][string]$Version, [string[]]$RequiredFiles = $script:SICommunityUpdateClientFiles)
    $have = Get-SICommunityRunningVersion -Root $PayloadRoot
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($RequiredFiles | Where-Object { $_ })) {
        $full = [string]$PayloadRoot; foreach ($seg in @("$c" -split '/')) { $full = [IO.Path]::Combine($full, $seg) }
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { $missing.Add([string]$c) }
    }
    $why = @()
    if ($have -ne $Version.Trim()) { $why += ("its VERSION says '{0}', the release is {1} -- every install would refuse it" -f $have, $Version.Trim()) }
    if ($missing.Count) { $why += ("it does not carry {0} -- installing it would end updates for the installs that take it" -f ($missing -join ', ')) }
    [pscustomobject]@{ Ok = (-not $why.Count); Version = $have; Missing = @($missing.ToArray()); Reason = $(if ($why.Count) { $why -join '; ' } else { ('VERSION {0}, and every file the update clients need' -f $have) }) }
}

function Get-SICommunityManifestUri {
    <# PURE. Invardia's Community route (the same one PIM's Community edition reads, 2026-10-28): <base>/api/updates/securityinsight/community/<ring>. #>
    param([Parameter(Mandatory)][string]$BaseUrl, [Parameter(Mandatory)][int]$Ring)
    '{0}/api/updates/{1}/community/{2}' -f $BaseUrl.TrimEnd('/', '\'), $script:SICommunityUpdateProduct, $Ring
}

# (Invoke-SICommunityManifestHttp, this retired VM client's own manifest GET, was removed in 3.1.81 -- framework
# UPDATE-RETRY-AFTER-1: it had no caller, and an unwrapped call to Invardia must not stay. The container updater's Community GET
# is Invoke-SIUpdaterCommunityManifestHttp, through Invoke-SIInvardiaRetry.)

function Read-SICommunityManifestAnswer {
    <#
        PURE. Invardia's answer -> @{ Action; Entry; Reason }: 200 + JSON = 'entry' (the signed answer { manifest, manifestB64,
        signature, keyId, downloadUrl }, checked by Test-SICommunityChannelEntry); 204 = 'none' (nothing released to the
        ring yet); 404 = 'refused' (no such ring); 200 without JSON = 'refused'; anything else = 'network' (asked again later).
    #>
    param([AllowNull()]$Answer, [int]$Ring)
    $st = if ($Answer) { [int]$Answer.Status } else { 0 }
    if ($st -eq 204) { return [pscustomobject]@{ Action = 'none'; Entry = $null; Reason = ("nothing is released to ring {0} yet" -f $Ring) } }
    if ($st -eq 404) { return [pscustomobject]@{ Action = 'refused'; Entry = $null; Reason = ("Invardia knows no Community ring {0} (404)" -f $Ring) } }
    if ($st -ne 200) { return [pscustomobject]@{ Action = 'network'; Entry = $null; Reason = ("the Community manifest answered {0}" -f $st) } }
    $e = $null; try { $e = "$($Answer.Body)".TrimStart([char]0xFEFF) | ConvertFrom-Json -ErrorAction Stop } catch { $e = $null }
    if (-not $e) { return [pscustomobject]@{ Action = 'refused'; Entry = $null; Reason = 'the Community manifest answer is not JSON' } }
    [pscustomobject]@{ Action = 'entry'; Entry = $e; Reason = '' }
}
function Test-SICommunityChannelEntry {
    <#
        PURE (given the keys). Everything about one ring's entry, BEFORE anything is downloaded.
        Returns @{ Action; Reason; Version; Sequence; Sha256; Size; DownloadUrl; IsRollback; ManualStep; Rollback (the signed
        "rollback": true mark, #1677); Lane ('security' = the signed mark of a security release, #1722; else '') }, Action:
          update   -- verified, newer sequence, nothing holds it
          current  -- this sequence is applied already (or this install already runs the version the ring names)
          hold     -- verified, but manualStep (not accepted) or minFromVersion (this install is older) holds it
          refused  -- signature, product, kind, ring binding, replay, link or shape -- nothing moves
    #>
    param([Parameter(Mandatory)]$Entry, [Parameter(Mandatory)][int]$Ring, [AllowNull()][object[]]$TrustedKeys,
          [long]$AppliedSequence = 0, [AllowEmptyString()][string]$RunningVersion = '', [long]$AcceptManualStepSequence = -1,
          [AllowEmptyString()][string]$DownloadPrefix = $script:SICommunityUpdateDownloadPrefix,
          # Invardia signs the ring into every Community manifest, so the update clients no longer pass this: a manifest that
          # names no ring is refused like one that names another ring. Kept only for callers that read an entry for display.
          [switch]$RingOptional)
    $out = { param($a, $why, $v = $null)
        [pscustomobject]@{ Action = $a; Reason = $why
            Version = $(if ($v) { $v.version } else { '' }); Sequence = $(if ($v) { [long]$v.sequence } else { [long]0 })
            Sha256 = $(if ($v) { $v.sha256 } else { '' }); Size = $(if ($v) { [long]$v.size } else { [long]0 })
            DownloadUrl = $(if ($v) { $v.downloadUrl } else { '' }); IsRollback = $false
            ManualStep = $(if ($v -and $v.manifest) { "$($v.manifest.manualStep)".Trim() } else { '' })
            # #1677 (ROLLBACK-MARK-1): "rollback": true read from the SIGNED manifest only -- the key exactly "rollback" (case-
            # sensitive) and a JSON boolean true; anything else = none
            Rollback = [bool]($v -and $v.manifest -and @($v.manifest.PSObject.Properties | Where-Object { [string]::Equals($_.Name, 'rollback', [StringComparison]::Ordinal) -and ($_.Value -is [bool]) -and $_.Value }).Count)
            # #1722: "lane": "security" read from the SIGNED manifest only, key and value exactly so -- the rule of the install route
            Lane = $(if ($v -and $v.manifest -and @($v.manifest.PSObject.Properties | Where-Object { [string]::Equals($_.Name, 'lane', [StringComparison]::Ordinal) -and ($_.Value -is [string]) -and $_.Value -ceq 'security' }).Count) { 'security' } else { '' }) } }
    $keys = @($TrustedKeys | Where-Object { $_ })
    $v = Test-InvardiaManifest -Response $Entry -TrustedKeys $keys -Kind $script:SICommunityUpdateKind -AppliedSequence ([int][Math]::Min([long][int]::MaxValue, [Math]::Max([long]0, $AppliedSequence))) `
            -RunningVersion $RunningVersion -Product $script:SICommunityUpdateProduct
    if (-not $v.ok) { return (& $out 'refused' $v.reason) }
    $m = $v.manifest
    # The signed ring IS the ring asked for: the ring-2 entry pasted into ring 3's slot must not reach ring 3 early.
    $signedRing = 0
    $hasRing = ($m.PSObject.Properties['ring'] -and "$($m.ring)".Trim())
    if (($hasRing -or -not $RingOptional) -and (-not [int]::TryParse("$($m.ring)", [ref]$signedRing) -or $signedRing -ne $Ring)) {
        return (& $out 'refused' ("the entry in ring {0}'s slot is signed for ring '{1}' -- refused" -f $Ring, $m.ring))
    }
    if ([long]$v.size -le 0) { return (& $out 'refused' 'the signed manifest carries no archive size') }
    if ("$DownloadPrefix".Trim() -and -not "$($v.downloadUrl)".StartsWith("$DownloadPrefix".Trim(), [StringComparison]::OrdinalIgnoreCase)) {
        return (& $out 'refused' ("the download link is not on the release host ({0})" -f "$DownloadPrefix".Trim()))
    }
    $r = & $out 'update' $v.reason $v
    if ($v.hold) {
        $ms = "$($m.manualStep)".Trim()
        if (-not $ms -or $AcceptManualStepSequence -ne [long]$v.sequence) { $r.Action = 'hold'; $r.Reason = $v.reason; return $r }
        # The manual step is accepted for exactly this sequence -- minFromVersion still holds on its own.
        $mf = "$($m.minFromVersion)".Trim()
        if ($mf -and "$RunningVersion".Trim() -and (Compare-InvardiaReleaseVersion "$RunningVersion" $mf) -lt 0) {
            $r.Action = 'hold'; $r.Reason = ("HELD -- {0} can only be installed from {1} or later; this install runs {2}" -f $v.version, $mf, $RunningVersion); return $r
        }
    }
    if ($AppliedSequence -gt 0 -and [long]$v.sequence -eq $AppliedSequence) {
        $r.Action = 'current'; $r.Reason = ("{0} (sequence {1}) is applied already" -f $v.version, $v.sequence); return $r
    }
    if ($AppliedSequence -le 0 -and "$RunningVersion".Trim() -and (Compare-InvardiaReleaseVersion "$RunningVersion" $v.version) -eq 0) {
        $r.Action = 'current'; $r.Reason = ("this install already runs {0}, the version ring {1} names (sequence {2})" -f $v.version, $Ring, $v.sequence); return $r
    }
    # #1677: the running version as the release it names ('3.1.90-dev' is 3.1.90, never lower)
    $rvNum = ConvertTo-SICommunityVersionText "$RunningVersion"
    if ($rvNum -and (Compare-InvardiaReleaseVersion $v.version $rvNum) -lt 0) {
        $r.IsRollback = $true; $r.Reason = ("ROLLBACK: ring {0} names {1} (sequence {2}), older than the {3} this install runs" -f $Ring, $v.version, $v.sequence, $RunningVersion)
    } else { $r.Reason = ("ring {0} has {1} (sequence {2})" -f $Ring, $v.version, $v.sequence) }
    $r
}

function Get-SICommunityFileSha256 {
    param([Parameter(Mandatory)][string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create(); $fs = [System.IO.File]::OpenRead($Path)
    try { ([BitConverter]::ToString($sha.ComputeHash($fs))).Replace('-', '').ToLowerInvariant() } finally { $fs.Dispose(); $sha.Dispose() }
}

function Get-SICommunityShippedFileHash {
    <#
        SHA-256 (lower-case hex) of a file's bytes with every CRLF read as LF -- a git checkout with autocrlf and a zip of
        the same release hash the same. -Bytes or -Path; $null when the file cannot be read.
    #>
    param([byte[]]$Bytes, [string]$Path)
    try {
        if ($Path) { $Bytes = [IO.File]::ReadAllBytes($Path) }
        if ($null -eq $Bytes) { return $null }
        if ([Array]::IndexOf($Bytes, [byte]13) -ge 0) {
            # Latin-1 maps every byte to one char and back, so this is a byte-exact CRLF -> LF
            $l1 = [System.Text.Encoding]::GetEncoding(28591)
            $Bytes = $l1.GetBytes($l1.GetString($Bytes).Replace("`r`n", "`n"))
        }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Dispose() }
    } catch { return $null }
}

function Expand-SICommunityArchive {
    <#
        The release zip -> -Destination, entry by entry: either slash, no rooted path, no '..' (a zip-slip entry is refused,
        and so is the whole archive). Returns the PAYLOAD ROOT: the folder that holds VERSION (the zip's root, or its one
        top folder). Throws with the reason.
    #>
    param([Parameter(Mandatory)][string]$ZipPath, [Parameter(Mandatory)][string]$Destination)
    Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    $destFull = [IO.Path]::GetFullPath($Destination).TrimEnd('\', '/')
    $zip = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($e in $zip.Entries) {
            $name = ConvertTo-SICommunityRelPath $e.FullName
            if (-not $name -or $name.EndsWith('/')) { continue }
            if ($name -match '(^|/)\.\.(/|$)' -or $name -match ':' -or $e.FullName -match '^[\\/]') { throw ("the archive holds an unsafe path '{0}' -- refused" -f $e.FullName) }
            $target = [IO.Path]::GetFullPath([IO.Path]::Combine($destFull, $name.Replace('/', [IO.Path]::DirectorySeparatorChar)))
            if (-not $target.StartsWith($destFull + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) { throw ("the archive holds an unsafe path '{0}' -- refused" -f $e.FullName) }
            New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($e, $target, $true)
        }
    } finally { $zip.Dispose() }
    if (Test-Path -LiteralPath ([IO.Path]::Combine($destFull, 'VERSION'))) { return $destFull }
    $tops = @(Get-ChildItem -LiteralPath $destFull -Force)
    if ($tops.Count -eq 1 -and $tops[0].PSIsContainer -and (Test-Path -LiteralPath ([IO.Path]::Combine($tops[0].FullName, 'VERSION')))) { return $tops[0].FullName }
    throw 'the archive holds no VERSION file -- it is not a SecurityInsight release'
}

# =====================================================================================================================
#  State
# =====================================================================================================================
# =====================================================================================================================
#  Seams (default: the real machine) -- every call that leaves the process
# =====================================================================================================================
# =====================================================================================================================
#  Apply on the VM folder: backup -> write -> health -> (container) -> commit, or restore
# =====================================================================================================================
# =====================================================================================================================
#  The update run
# =====================================================================================================================
