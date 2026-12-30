#Requires -Version 5.1
<#
    SecurityInsight -- what setup\Install-SIUpdaterJob.ps1 does to an EXISTING updater job (found live on internal ring 1,
    2026-10-10): re-running the setup for its role grants -- what the "needs customer action" text tells a customer to do --
    planned to point caj-si-updater at si-updater:v<VERSION> while the job ran the image it had rolled itself to
    (si-updater:v3.0.0.<stamp>-<commit>, tags si-updater-image / si-updater-previous). That would DOWNGRADE the updater.

      Get-SISetupRelease         the release this package is, and the tag its updater image carries in the install's registry.
      Get-SIUpdaterImageVersion  the version of the updater a job runs ('' = could not be read).
      Resolve-SIUpdaterJobImage  the NEWER of the two (3.1.122): an existing job keeps the image it runs (else its
                                 si-updater-image tag's) unless that one is an OLDER release than this setup's; one whose version
                                 cannot be read is kept and said. An explicit -Image changes it; a new job gets the image this
                                 setup builds.
      Resolve-SIUpdaterJobSize   an existing job keeps its size when it is at least 4 CPU / 8 GiB, else it is raised to that
                                 floor -- never lowered.
    PURE. PS 5.1 safe.
#>

function Get-SISetupRelease {
    <#
        3.1.122: the release this package is: @{ Version; Commit ('' = the package names none); Tag }. Tag = what the updater's own
        update gives its image (container\updater\_shared\SI-UpdaterSelf.ps1 New-SIUpdaterBuildTag: v<version>-<commit, 12>, 'build'
        without one) -- the receiver of the queue start is pinned to the image under exactly that tag
        (SI-UpdaterWakeSetup.ps1 Get-SIUpdaterWakeRelease), and a tag of the version alone was never found by it.
    #>
    param([Parameter(Mandatory)][string]$SolutionRoot)
    $ver = ([IO.File]::ReadAllText([IO.Path]::Combine($SolutionRoot, 'VERSION'))).Trim()
    $com = ''
    $sc = [IO.Path]::Combine($SolutionRoot, 'SOURCE-COMMIT.txt'); $bj = [IO.Path]::Combine($SolutionRoot, 'BUILD.json')
    try {
        if ([IO.File]::Exists($sc)) { $com = (([IO.File]::ReadAllText($sc)).Trim() -split '\s+')[0] }
        if ($com -notmatch '^[0-9a-fA-F]{7,40}$' -and [IO.File]::Exists($bj)) { $com = [string](([IO.File]::ReadAllText($bj)) | ConvertFrom-Json).commit }
    } catch { $com = '' }
    $com = "$com".Trim().ToLowerInvariant(); if ($com -notmatch '^[0-9a-f]{7,40}$') { $com = '' }
    [pscustomobject]@{ Version = $ver; Commit = $com; Tag = ('v{0}-{1}' -f $ver, $(if ($com) { $com.Substring(0, [Math]::Min(12, $com.Length)) } else { 'build' })) }
}

function Get-SIUpdaterImageVersion {
    <#
        The version of the updater -Job runs (else, with no image on it, of its tag si-updater-image): the release tag in the image's
        name; an image named by its digest alone: the release tags the registry gives that digest (-DigestTags { param($Digest) }),
        else the label written with the image (invardia-code-version). '' = could not be read. Never throws.
    #>
    param([AllowNull()]$Job, [scriptblock]$DigestTags)
    # (the three parts of the release only: an older tag carries the time of its build as a fourth, too large for a version number)
    $rx = '^v(\d+\.\d+\.\d+)(?:\.\d+)?(?:-[0-9A-Za-z]+)?$'
    $tagOf = { param($n) try { if ($Job.tags -and $Job.tags.PSObject.Properties[$n]) { "$($Job.tags.$n)".Trim() } else { '' } } catch { '' } }
    if ($null -eq $Job) { return '' }
    $img = ''; try { $img = "$(@($Job.properties.template.containers | Where-Object { $_ })[0].image)".Trim() } catch { $img = '' }
    if (-not $img) { $img = & $tagOf 'si-updater-image' }
    $digest = if ($img -match '@(sha256:[0-9a-fA-F]{64})$') { $Matches[1].ToLowerInvariant() } else { '' }
    $name = (($img -replace '@sha256:[0-9a-fA-F]{64}$', '') -split '/')[-1]
    $tag = if ($name -match ':') { ($name -split ':')[-1] } elseif (-not $digest) { $name } else { '' }
    if ($tag -match $rx) { return $Matches[1] }
    if (-not $digest) { return '' }
    if ($DigestTags) {
        $found = @(); try { $found = @(& $DigestTags $digest | ForEach-Object { if ("$_" -match $rx) { $Matches[1] } } | Select-Object -Unique) } catch { $found = @() }
        if ($found.Count -eq 1) { return $found[0] }
    }
    $lb = & $tagOf 'invardia-code-version'
    if ($lb -match '^(\d+\.\d+\.\d+)(?:\.\d+)?$') { $Matches[1] } else { '' }
}

function Resolve-SIUpdaterJobImage {
    <#
        PURE. -Existing: the job as ARM returns it ($null = no job yet); -Default: the image this setup builds
        (<registry>/si-updater:<Get-SISetupRelease Tag>); -Explicit: an -Image the person passed (a full reference, or a tag /
        name:tag of si-updater in -LoginServer). 3.1.122: -Version = this setup's release, -Runs = the version the job runs
        (Get-SIUpdaterImageVersion): an OLDER updater is raised to -Default, never one moved back; -Runs '' = kept, Unread. Returns
        @{ Image; Build (this setup must build -Default); Source = explicit | job | tag | raised | new; Why; Unread }.
    #>
    param($Existing, [Parameter(Mandatory)][string]$Default, [AllowEmptyString()][string]$Explicit, [AllowEmptyString()][string]$LoginServer,
          [AllowEmptyString()][string]$Version = '', [AllowEmptyString()][string]$Runs = '')
    $mk = { param($img, $build, $src, $why, $unread) [pscustomobject]@{ Image = $img; Build = [bool]$build; Source = $src; Why = $why; Unread = [bool]$unread } }
    $e = "$Explicit".Trim()
    if ($e) {
        $img = if ($e -match '/') { $e } elseif ($e -match ':') { '{0}/{1}' -f $LoginServer, $e } else { '{0}/si-updater:{1}' -f $LoginServer, $e }
        return (& $mk $img ($img -eq $Default) 'explicit' ('the image you passed (-Image): {0}' -f $img))
    }
    if ($null -ne $Existing) {
        $cur = ''
        try { $cur = [string](@($Existing.properties.template.containers | Where-Object { $_ })[0].image) } catch { $cur = '' }
        $tag = ''
        try { if ($Existing.tags -and $Existing.tags.PSObject.Properties['si-updater-image']) { $tag = [string]$Existing.tags.'si-updater-image' } } catch { $tag = '' }
        $rv = $null; $dv = $null
        # (a fourth part is the time of a build, too large for a version number: the release is the first three)
        $Runs = "$Runs".Trim() -replace '^(\d+\.\d+\.\d+)\.\d+$', '$1'; $Version = "$Version".Trim() -replace '^(\d+\.\d+\.\d+)\.\d+$', '$1'
        if ($Version -and ($cur.Trim() -or $tag.Trim())) {
            if (-not [version]::TryParse("$Runs".Trim(), [ref]$rv) -or -not [version]::TryParse($Version.Trim(), [ref]$dv)) {
                return (& $mk $(if ($cur.Trim()) { $cur.Trim() } else { $tag.Trim() }) $false $(if ($cur.Trim()) { 'job' } else { 'tag' }) ('the version of the updater this install runs could not be read, so its image is kept: {0}' -f $(if ($cur.Trim()) { $cur.Trim() } else { $tag.Trim() })) $true)
            }
            if ($rv -lt $dv) { return (& $mk $Default $true 'raised' ('the updater of this install is an older release ({0}); it gets this one: {1}' -f "$Runs".Trim(), $Default)) }
        }
        if ($cur.Trim()) { return (& $mk $cur.Trim() $false 'job' ('the job keeps the image it runs: {0} (pass -Image to change it; the updater moves itself to the version your ring approves)' -f $cur.Trim())) }
        if ($tag.Trim()) { return (& $mk $tag.Trim() $false 'tag' ('the job keeps the image it last rolled to (tag si-updater-image): {0}' -f $tag.Trim())) }
    }
    & $mk $Default $true 'new' ('a new job: the image this setup builds, {0}' -f $Default)
}

function Resolve-SIUpdaterJobSize {
    <#
        PURE. The size an existing updater job gets: its own when it is at least -MinCpu / -MinMemoryGi (4 / 8 -- the registry
        build ran out of memory on 0.5 / 1), else raised to that floor (each value at least its floor; never lowered).
        Returns @{ Change; Cpu; Memory ('<n>Gi'); Why }.
    #>
    param($Existing, [double]$MinCpu = 4, [double]$MinMemoryGi = 8)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $c = $null; try { $c = @($Existing.properties.template.containers | Where-Object { $_ })[0] } catch { $c = $null }
    $cpu = 0.0; $mem = 0.0
    if ($c -and $c.resources) {
        try { $cpu = [double]::Parse([string]$c.resources.cpu, $inv) } catch { $cpu = 0.0 }
        $m = [regex]::Match([string]$c.resources.memory, '^\s*([0-9]+(?:\.[0-9]+)?)\s*Gi\s*$'); if ($m.Success) { $mem = [double]::Parse($m.Groups[1].Value, $inv) }
    }
    if ($cpu -ge $MinCpu -and $mem -ge $MinMemoryGi) { return [pscustomobject]@{ Change = $false; Cpu = ''; Memory = ''; Why = ('keeps its size: {0} CPU / {1}' -f $c.resources.cpu, $c.resources.memory) } }
    $nc = [Math]::Max($cpu, $MinCpu); $nm = [Math]::Max($mem, $MinMemoryGi)
    [pscustomobject]@{ Change = $true; Cpu = $nc.ToString('0.0#', $inv); Memory = ('{0}Gi' -f $nm.ToString($inv)); Why = ('raised to {0} CPU / {1}Gi (it had {2} / {3})' -f $nc.ToString('0.0#', $inv), $nm.ToString($inv), $(if ($c) { $c.resources.cpu } else { '?' }), $(if ($c) { $c.resources.memory } else { '?' })) }
}
