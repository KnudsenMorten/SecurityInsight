#Requires -Version 5.1
<#
    SecurityInsight (vendor) -- THE RELEASE NUMBER (#919, owner decision 2026-10-28): from SI's next release on, versions are
    3.0.1, 3.0.2, ... -- the PATCH grows per release, the MINOR for a real feature release (VERSION says 3.1.0) -- instead of
    3.0.0.<yyyyMMddHHmm>. The date / build stays where it is read: BUILD.json (built, display, shortCommit), the release
    notes, the support bundle and the version badge's tooltip. Never a date in the number.

    #938 (owner 2026-10-29): THE TREE'S VERSION IS THE RELEASE NUMBER, and only a REGISTERED number is used up.
      * TAKEN = a number Invardia holds: every ring's Version / PreviousVersion in Release-SI's release-state.json, and every
        number recorded as REGISTERED there (assignedVersions, Registered = true -- written by Save-SIReleaseVersionRegistered
        right after Invardia accepted the package). A number decided for an attempt that stopped before (a red gate, a
        failed build) is NOT taken: the next attempt -- whatever its commit -- uses the same number.
      * Get-SINextReleaseVersion: the number is VERSION (major.minor.patch) when it is greater than every taken number. A
        number this SAME commit registered before is used again (the next ring of the same release). VERSION at or below
        the highest taken number is REFUSED, naming the next free number (set VERSION to it, with its release-notes entry);
        so is a MAJOR jump (the major only is compared: 3.0.1 after 3.0.0.<build> is fine; 2.x never leads to 3.x -- v3 is
        installed side by side). Repeatable: the same inputs give the same number (no clock).
      * every compare is numeric per part, 64-bit, a missing part = 0 -- the rule of every compare SI uses (the updater,
        the run gate, the Invardia manifest, the Community channel, the telemetry's fixedIn): 3.0.1 > 3.0.0.202610272235.
    PURE except Resolve-SIReleaseVersion (reads the state), Save-SIReleaseVersionRegistered (writes it) and
    Invoke-SICommunityPublishDispatch (never dispatches itself: COMMUNITY-IMAGE-PATCH-2 names the step). PS 5.1 and 7.
#>
# PUB-6: the vendor's tools are named through the ONE seam (engine/_shared/SI-ProParts.ps1)
if (-not (Get-Command -Name Get-SIProPartRelative -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'engine', '_shared', 'SI-ProParts.ps1')) }

function ConvertTo-SIReleaseVersionParts {
    <# PURE. '3.0.1' -> 3,0,1 (64-bit); a leading 'v' and '+build' / '-label' tails are not read. $null when not a version. #>
    param([AllowNull()][AllowEmptyString()][string]$Version)
    $m = [regex]::Match("$Version".Trim(), '^v?(\d{1,18}(?:\.\d{1,18}){0,4})')
    if (-not $m.Success) { return $null }
    , [long[]]@($m.Groups[1].Value.Split('.') | ForEach-Object { [long]$_ })
}

function Compare-SIReleaseVersion {
    <# PURE. -1 / 0 / 1, numeric per part (64-bit), a missing part counts as 0. $null when either is not a version. #>
    param([AllowNull()][AllowEmptyString()][string]$A, [AllowNull()][AllowEmptyString()][string]$B)
    $pa = ConvertTo-SIReleaseVersionParts $A; $pb = ConvertTo-SIReleaseVersionParts $B
    if ($null -eq $pa -or $null -eq $pb) { return $null }
    for ($i = 0; $i -lt [Math]::Max($pa.Count, $pb.Count); $i++) {
        $x = if ($i -lt $pa.Count) { $pa[$i] } else { [long]0 }; $y = if ($i -lt $pb.Count) { $pb[$i] } else { [long]0 }
        if ($x -lt $y) { return -1 }; if ($x -gt $y) { return 1 }
    }
    0
}

function Get-SIReleaseStateField {
    <# PURE. One field of a state object (hashtable or object); $null when absent. #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [System.Collections.IDictionary]) { return $Object[$Name] }
    if ($Object.PSObject.Properties[$Name]) { return $Object.$Name }
    $null
}

function Get-SIReleaseTakenFromState {
    <# PURE. Every number Invardia holds, from the release state (-State, Release-SI's release-state.json): each ring's
       Version (with the ring's Commit) and PreviousVersion, and each number recorded as REGISTERED (assignedVersions with
       Registered = true). A number only DECIDED for an attempt that stopped is not taken. Returns @(@{ Version; Commit }). #>
    param($State)
    $out = New-Object System.Collections.Generic.List[object]
    if ($null -eq $State) { return @() }
    foreach ($r in 0..3) {
        $rec = Get-SIReleaseStateField $State ("ring$r")
        $v = "$(Get-SIReleaseStateField $rec 'Version')".Trim()
        if ($v) { $out.Add([pscustomobject]@{ Version = $v; Commit = "$(Get-SIReleaseStateField $rec 'Commit')".Trim() }) }
        $pv = "$(Get-SIReleaseStateField $rec 'PreviousVersion')".Trim()
        if ($pv) { $out.Add([pscustomobject]@{ Version = $pv; Commit = '' }) }
    }
    foreach ($a in @(Get-SIReleaseStateField $State 'assignedVersions')) {
        if (-not $a -or -not [bool](Get-SIReleaseStateField $a 'Registered')) { continue }
        $v = "$(Get-SIReleaseStateField $a 'Version')".Trim()
        if ($v) { $out.Add([pscustomobject]@{ Version = $v; Commit = "$(Get-SIReleaseStateField $a 'Commit')".Trim() }) }
    }
    $out.ToArray()
}

function Get-SIReleaseVersionsFromState {
    <# PURE. The taken numbers (Get-SIReleaseTakenFromState) as text, unique. #>
    param($State)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($t in @(Get-SIReleaseTakenFromState -State $State)) { $v = [string]$t.Version; if ($v -and -not $out.Contains($v)) { $out.Add($v) } }
    $out.ToArray()
}

function Test-SIReleaseMajorJump {
    <# PURE. #919 (3) / (4): is -To another MAJOR than -From? The MAJOR only (3.0.1 after 3.0.0.202610272235: no; 2.2.460 -> 3.0.1:
       yes). $false when either is not a version (nothing to compare). #>
    param([AllowNull()][AllowEmptyString()][string]$From, [AllowNull()][AllowEmptyString()][string]$To)
    $a = ConvertTo-SIReleaseVersionParts $From; $b = ConvertTo-SIReleaseVersionParts $To
    if ($null -eq $a -or $null -eq $b) { return $false }
    ($a[0] -ne $b[0])
}

function Test-SIReleaseSameCommit {
    <# PURE. Two commit ids name the same commit: BOTH full 40-hex ids and equal (case ignored). BUILD-COMMIT-1: never a
       prefix match -- a short recorded commit names no commit here. Empty = never. #>
    param([AllowNull()][AllowEmptyString()][string]$A, [AllowNull()][AllowEmptyString()][string]$B)
    $x = "$A".Trim().ToLowerInvariant(); $y = "$B".Trim().ToLowerInvariant()
    if ($x -notmatch '^[0-9a-f]{40}$' -or $y -notmatch '^[0-9a-f]{40}$') { return $false }
    $x -ceq $y
}

function Test-SIReleaseRefNamed {
    <# PURE. BUILD-COMMIT-1 (review A-L2): may -Ref be handed to git rev-parse to find a release commit? Only a full 40-hex id
       or a NAMED ref (HEAD, origin/si-v3, a tag): never a short id (any all-hex text that is not 40 characters), and never a
       ref with revision syntax (^ ~ : @{) -- "abc1234^0" / "abc1234~0" would make git expand a short id by its prefix.
       Empty = $false. #>
    param([AllowNull()][AllowEmptyString()][string]$Ref)
    $r = "$Ref".Trim()
    if (-not $r) { return $false }
    if ($r -match '^[0-9a-fA-F]{40}$') { return $true }
    if ($r -match '^[0-9a-fA-F]+$') { return $false }
    if ($r.IndexOfAny([char[]]@('^', '~', ':')) -ge 0 -or $r.Contains('@{')) { return $false }
    if ($r -match '^[0-9a-fA-F]{4,39}[^0-9a-zA-Z_./-]') { return $false }
    $true
}

function Get-SINextReleaseVersion {
    <#
        PURE. #919 / #938: the version of the next release. -BaseVersion: the tree's VERSION (major.minor.patch) -- the number
        itself; -Released: every TAKEN number (Get-SIReleaseVersionsFromState); -Commit and -Assigned (@(@{ Version; Commit }),
        Get-SIReleaseTakenFromState): a number THIS commit registered before is used again. Returns @{ Ok; Version; Reason;
        Highest; NextFree }:
          * VERSION, when it is greater than every taken number (a number decided for an attempt that stopped is not taken);
          * the number this commit registered, when it is VERSION (the same release, another ring);
          * refused (Ok = $false) when VERSION is not greater than the highest taken number -- NextFree names the number to
            set -- or when VERSION's MAJOR is not the highest taken major (a major jump is the owner's decision).
    #>
    param([Parameter(Mandatory)][string]$BaseVersion, [string[]]$Released = @(), [string]$Commit = '', [object[]]$Assigned = @())
    $no = { param($why, $hi, $free) [pscustomobject]@{ Ok = $false; Version = ''; Reason = $why; Highest = $hi; NextFree = $free } }
    $base = ConvertTo-SIReleaseVersionParts $BaseVersion
    # #1655 (framework IMAGE-NO-VERSION-1 v2 point 6, owner 2026-12-10: "always increment for feature rel"): a CODE release is
    # major.minor.patch, never a fourth part -- this helper decides only code release numbers and only ever proposes the next
    # three-part one (an image patch numbers itself: Get-SIImagePatchVersion; a date stamp 3.0.0.<build> is the retired numbering)
    if ($null -eq $base -or $base.Count -ne 3 -or "$BaseVersion".Trim() -notmatch '^\d{1,18}\.\d{1,18}\.\d{1,18}$') {
        $free = if ($null -ne $base -and $base.Count -ge 3) { '{0}.{1}.{2}' -f $base[0], $base[1], ($base[2] + 1) } else { '' }
        return (& $no ("VERSION '{0}' is not major.minor.patch -- a code release never takes a four-part version{1}" -f $BaseVersion, $(if ($free) { " (set VERSION to $free)" } else { '' })) '' $free)
    }
    $baseText = ($base | ForEach-Object { [string]$_ }) -join '.'
    $rel = @(@($Released) + @(@($Assigned) | Where-Object { $_ } | ForEach-Object { [string]$_.Version }) | Where-Object { $null -ne (ConvertTo-SIReleaseVersionParts $_) })
    $hi = ''; foreach ($v in $rel) { if (-not $hi -or (Compare-SIReleaseVersion $v $hi) -gt 0) { $hi = $v } }
    if ($hi -and (Test-SIReleaseMajorJump -From $hi -To $baseText)) {
        return (& $no ("VERSION {0} is another MAJOR than the highest released {1} -- a major version is the owner's decision (side by side), never a release number" -f $baseText, $hi) $hi '')
    }
    # the same release again (another ring): a number THIS commit registered, and it is VERSION
    foreach ($a in @($Assigned)) {
        if (-not $a) { continue }
        if ((Test-SIReleaseSameCommit "$($a.Commit)" $Commit) -and (Compare-SIReleaseVersion "$($a.Version)" $baseText) -eq 0) {
            return [pscustomobject]@{ Ok = $true; Version = $baseText; Highest = $hi; NextFree = ''
                                      Reason = ('{0}: registered for this commit before -- the same release again' -f $baseText) }
        }
    }
    if ($hi -and (Compare-SIReleaseVersion $baseText $hi) -le 0) {
        $hp = ConvertTo-SIReleaseVersionParts $hi
        $free = '{0}.{1}.{2}' -f $hp[0], $(if ($hp.Count -ge 2) { $hp[1] } else { 0 }), ($(if ($hp.Count -ge 3) { $hp[2] } else { 0 }) + 1)
        return (& $no ("VERSION {0} is not greater than the highest released or registered number {1} -- set VERSION to {2} (and add its release-notes entry), then release again" -f $baseText, $hi, $free) $hi $free)
    }
    [pscustomobject]@{ Ok = $true; Version = $baseText; Highest = $hi; NextFree = ''
                       Reason = $(if ($hi) { ('{0}: VERSION, greater than the highest released or registered {1}' -f $baseText, $hi) } else { ('{0}: the first release' -f $baseText) }) }
}

function Test-SIReleaseCodeVersion {
    <#
        PURE. #1655 (framework IMAGE-NO-VERSION-1 v2 point 6; owner 2026-12-10: "pls dont reference the old wrong version number if
        img release i see 3,1,.88.1" / "always increment for feature rel"): may Release-SI release VERSION -Version? A code release
        (fix or feature: no -ImagePatchBranch) is major.minor.patch ONLY -- a four-part VERSION is refused, naming the next
        three-part number. With -ImagePatchBranch (si-v3-imgpatch/<x.y.z.n>, the image patch's own narrow mode) VERSION must be
        exactly the branch's number. Returns @{ Ok; Why; NextFree }.
    #>
    param([AllowEmptyString()][string]$Version, [AllowEmptyString()][string]$ImagePatchBranch = '')
    $v = "$Version".Trim()
    $br = "$ImagePatchBranch".Trim()
    if ($br) {
        $want = $br -replace '^si-v3-imgpatch/', ''
        if ($v -match '^\d{1,12}(\.\d{1,12}){3}$' -and $v -eq $want) { return [pscustomobject]@{ Ok = $true; Why = ('{0}: the image patch of its own branch {1}' -f $v, $br); NextFree = '' } }
        return [pscustomobject]@{ Ok = $false; Why = ("VERSION '{0}' is not the number of the image patch branch {1} ('{2}') -- nothing is released" -f $v, $br, $want); NextFree = '' }
    }
    if ($v -match '^\d{1,18}\.\d{1,18}\.\d{1,18}$') { return [pscustomobject]@{ Ok = $true; Why = ('{0}: a three-part code release number' -f $v); NextFree = '' } }
    $p = ConvertTo-SIReleaseVersionParts $v
    $free = if ($null -ne $p -and $p.Count -ge 3) { '{0}.{1}.{2}' -f $p[0], $p[1], ($p[2] + 1) } else { '' }
    [pscustomobject]@{ Ok = $false; NextFree = $free
                       Why = ("VERSION '{0}' is not major.minor.patch -- a code release (fix or feature) never takes a four-part version; it always increments the third part{1}. Nothing is released (IMAGE-NO-VERSION-1)" -f $v, $(if ($free) { ": set VERSION to $free (with its release-notes and What's new entries)" } else { '' })) }
}

function Read-SIReleaseStateFile {
    <# The release state (-StateFile); $null when there is none. THROWS when it cannot be read (never a guessed number). #>
    param([Parameter(Mandatory)][string]$StateFile)
    if (-not (Test-Path -LiteralPath $StateFile)) { return $null }
    try { [IO.File]::ReadAllText($StateFile) | ConvertFrom-Json }
    catch { throw ("the release state {0} could not be read ({1}) -- the release number is not decided from a guess" -f $StateFile, $_.Exception.Message) }
}

function Resolve-SIReleaseVersion {
    <#
        #919 / #938: the version of the release of -Commit, DECIDED (never recorded here) from the release state (-StateFile,
        Release-SI's release-state.json: the taken numbers) and the tree's VERSION (-BaseVersion). The number is recorded only
        when Invardia accepted the package (Save-SIReleaseVersionRegistered, Publish-SIRelease), so an attempt that stops
        before uses up nothing. THROWS when the number is refused (Get-SINextReleaseVersion). Returns the decision.
    #>
    param([Parameter(Mandatory)][string]$StateFile, [Parameter(Mandatory)][string]$BaseVersion, [Parameter(Mandatory)][string]$Commit)
    $st = Read-SIReleaseStateFile -StateFile $StateFile
    $taken = @(Get-SIReleaseTakenFromState -State $st)
    $d = Get-SINextReleaseVersion -BaseVersion $BaseVersion -Released @($taken | ForEach-Object { [string]$_.Version }) -Commit $Commit -Assigned $taken
    if (-not $d.Ok) { throw ("the release number is refused: {0}" -f $d.Reason) }
    $d
}

function Save-SIReleaseVersionRegistered {
    <#
        #938: records -Version as REGISTERED for -Commit in the release state (assignedVersions, Registered = true, the last
        50) -- called right after Invardia accepted the package. From then on the number is taken. The file is read again just
        before the write (another ring's release may have written since); every other field is kept. Returns $true.
    #>
    param([Parameter(Mandatory)][string]$StateFile, [Parameter(Mandatory)][string]$Version, [string]$Commit = '')
    $fresh = $null; if (Test-Path -LiteralPath $StateFile) { try { $fresh = [IO.File]::ReadAllText($StateFile) | ConvertFrom-Json } catch { $fresh = $null } }
    $o = [ordered]@{}; if ($fresh) { foreach ($pp in $fresh.PSObject.Properties) { $o[$pp.Name] = $pp.Value } }
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($a in @($(if ($o.Contains('assignedVersions')) { $o['assignedVersions'] }))) { if ($a -and "$($a.Version)" -ne $Version) { $list.Add($a) } }
    $list.Add([pscustomobject]([ordered]@{ Version = $Version; Commit = $Commit; Registered = $true; RegisteredUtc = [datetime]::UtcNow.ToString('o') }))
    $o['assignedVersions'] = @($list | Select-Object -Last 50)
    $dir = Split-Path -Parent $StateFile; if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    [IO.File]::WriteAllText($StateFile, (ConvertTo-Json -InputObject $o -Depth 6), (New-Object System.Text.UTF8Encoding($false)))
    $true
}

function Get-SICommunityPublishDispatch {
    <#
        PURE. COMMUNITY-IMAGE-PATCH-2 (owner 2026-12-07, replaces the interim -1) + PUBLISH-DISPATCH-1 point 3: a four-part
        version is an image-only patch, and it IS published to Community -- after the Pro ring 0/1 proof, ONE publish-release
        dispatch with the four-part version, sent by Invardia's shared image update (SHARED-METHOD-1;
        3.1.97: no SecurityInsight tool is named any more), followed by the zip check and the register. This helper never
        dispatches itself and names no command (Command ''). Returns @{ Needed ($true for a four-part version); Tag; Args (@()); Command (the
        step to run, '' when none); Api ($null -- never a direct API call); Why }. A three-part version: its Community
        publish is the release's own dispatch (Needed $false here). -TagTriggerFourPart is still taken and changes nothing.
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Version, [string]$Repo = 'KnudsenMorten/AutomateIT', [string]$Solution = 'SecurityInsight', [switch]$TagTriggerFourPart)
    $v = "$Version".Trim()
    $tag = '{0}-v{1}' -f $Solution, $v
    if ($v -notmatch '^\d{1,6}(\.\d{1,12}){3}$') { return [pscustomobject]@{ Needed = $false; Tag = $tag; Args = @(); Command = ''; Api = $null; Why = ('{0} is not a 4-part version -- its Community publish is the release''s own publish-release dispatch' -f $v) } }
    # 3.1.94: the tool is deleted from this tree (SHARED-METHOD-1 pick 1 -- Invardia's shared image update at every install); a
    # four-part patch the still-running central job cuts for an OLDER ring is stepped from that release's own tree until it is held
    # 3.1.97: no SecurityInsight command is named any more -- the step is Invardia's shared image update
    [pscustomobject]@{ Needed = $true; Tag = $tag; Args = @(); Command = ''; Api = $null
        Why = ('image-only patch {0} goes to Community after the Pro ring 0/1 proof: Invardia''s shared image update carries it (SHARED-METHOD-1) -- nothing for SecurityInsight to run; it sends its ONE publish-release dispatch, checks the zip and registers it (COMMUNITY-IMAGE-PATCH-2)' -f $v) }
}

function Invoke-SICommunityPublishDispatch {
    <#
        COMMUNITY-IMAGE-PATCH-2: never dispatches itself -- a four-part version's ONE publish-release dispatch is sent by the
        image-patch Community step after the Pro ring 0/1 proof; Line names that step (Needed $true), any other version needs
        nothing here (Line ''). -Gh, -Api, -Repo and -TagTriggerFourPart are still taken (callers pass them) and are never
        called. Returns @{ Needed; Dispatched ($false); Command; Line }. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Version, [scriptblock]$Gh, [string]$Repo = 'KnudsenMorten/AutomateIT', [scriptblock]$Api, [switch]$TagTriggerFourPart)
    $d = Get-SICommunityPublishDispatch -Version $Version -Repo $Repo
    [pscustomobject]@{ Needed = [bool]$d.Needed; Dispatched = $false; Command = $d.Command; Line = $(if ($d.Needed) { $d.Why } else { '' }) }
}
