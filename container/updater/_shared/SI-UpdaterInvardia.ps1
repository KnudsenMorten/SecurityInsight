#Requires -Version 5.1
<#
    caj-si-updater -- UPDATES FROM INVARDIA (#240): THE ONE UPDATE CLIENT OF BOTH EDITIONS (framework PRO-COMMUNITY-SAME,
    owner 2026-11-11: "it must be same pro community"). The client is engine/_shared/SI-InvardiaUpdate.ps1 (carried by the
    image under /si); this file wires it to the updater's REST sign-in (#521) and to the build / roll / verify and template
    gate. Pro and Community installs run every step below the same way; ONLY the manifest address and its credential differ
    (Resolve-SIUpdaterUpdateRoute): an install with a licence asks Invardia's install route with its install key; a Community
    install without one asks Invardia's anonymous Community route for its ring (_shared/SI-UpdaterCommunity.ps1) and takes the
    public release zip (the package source). The template channel is a licensed feature: asked on the install route only.

    One run:
      1. the install key: in the install's Key Vault (SI-Invardia-InstallKey), else CLAIMED from Invardia with the licence
         and the tenant of the SPN's own token (a 409 is reported and never claimed again in a loop). CLAIM AGAIN, ONCE:
         after Invardia support said so, an Admin asks for one more claim (Settings > Updates in the web app writes
         cfg.InstallState 'InstallKeyClaimAgain' -- DATA-SI3-B011: the request row only, never the job's environment). The run takes
         the request away first, then claims once -- claimed, or held again on another 409; never a loop;
      2. Pro: the TEMPLATES manifest -- is a template pack released for this install's ring at all (then templates follow
         that channel, and a code roll does not republish the release's own templates);
      3. the CODE manifest (skipped when the customer blocks 'engine-image'): verified, sequence checked, HOLD on a manual
         step; a version other than the one the jobs run -> download, size + SHA-256, the archive's shape and VERSION,
         extract, Invoke-SIUpdaterRoll (template gate, build, roll, verify, restore on failure);
      4. Pro: a newer template pack -> download, verify, then the template-pack gate with the code the jobs now run;
      5. the state (source, last manifest per kind, applied sequence, holds, last check) into the Key Vault
         (SI-Update-State) and, on Pro, cfg.InstallState 'UpdateState' for the web app and the health check.

    THE RING (framework RING-AUTHORITY-1, owner 2026-11-30 "Invardia's record (Recommended)"; replaces the ring part of
    UPDATE-1.7): on the INSTALL route (Pro) the ring is Invardia's RECORD of this install -- the updater asks POST /head
    WITHOUT a ring and pulls for the ring it names (Resolve-SIInvardiaRingAuthority, the same rule as PIM and EPS). The
    ring it names is written to cfg.InstallState 'Ring', source 'record' (Save-SIUpdaterInstallRing), where the wake-up of the
    pipeline, the forced-update check, the heartbeat and the image job read it. Invardia cannot be reached (no answer / 408 / 5xx) = the
    LAST ring it gave. No ring on record (409 noRingOnRecord, 422 [ring]), or never one and no answer = nothing is asked and the
    version stays: said on the page and in the report. A 429, a refusal (401 / 403 / 404 / another 4xx) or a 200 without a usable
    ring = NO pull this run (said, asked again next run). The install's OWN ring is never used there.
    The signed manifest must name the ring pulled for. The anonymous Community route is out of scope: it keeps its own
    ring, and one that never recorded one takes ring 3 (broad). Rings 0-3 for both editions.

    The updater job's environment: SI_UPDATER_KEY_VAULT (required) and the pointer / sign-in only. DATA-SI3-B011: the ring,
    the address (SI_InvardiaUpdate_BaseUrl) and the switches come from the database; the one-shot acceptances are rows --
    the manual-step acceptance (cfg.ConfigApproval, Kind update-manual-step, an Admin on Settings > Updates: releases a
    manual-step HOLD for exactly that sequence), the 'claim it again' request (cfg.InstallState 'InstallKeyClaimAgain') and
    the template change (the Template releases page). The updater SPN needs Key Vault Secrets Officer there.
#>

function Find-SIUpdaterInvardiaRoot {
    <# The SecurityInsight code the updater image carries (/si), or -- from a checkout -- this solution's root. #>
    param([string[]]$Candidates)
    if (-not $Candidates) { $Candidates = @('/si', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..')) }
    foreach ($c in $Candidates) {
        if ($c -and (Test-Path -LiteralPath ([IO.Path]::Combine($c, 'engine', '_shared', 'SI-InvardiaUpdate.ps1')))) { return [IO.Path]::GetFullPath($c) }
    }
    $null
}

function ConvertFrom-SIUpdaterManualStepAccept {
    <# PURE. 'code:17,templates:4' -> @{ code = 17; templates = 4 }; a kind not named = -1 (nothing accepted). 'community:<n>'
       (the form a Community install's earlier updater took) is the code kind. #>
    param([AllowEmptyString()][string]$Text)
    $h = @{ code = [long]-1; templates = [long]-1 }
    foreach ($p in @("$Text" -split '[,;\s]+' | Where-Object { $_ })) {
        if ($p -match '^(code|templates|community):(\d{1,18})$') { $h[$(if ($Matches[1] -eq 'community') { 'code' } else { $Matches[1] })] = [long]$Matches[2] }
    }
    $h
}

# the roll steps (pre-roll, post-roll, self-retry, the state row, the running release)
. ([IO.Path]::Combine($PSScriptRoot, 'SI-UpdaterRollSteps.ps1'))
# the Community manifest address and package of the one client (PRO-COMMUNITY-SAME)
. ([IO.Path]::Combine($PSScriptRoot, 'SI-UpdaterCommunity.ps1'))
# framework SEC-LANE-1: the short image-only update path (an image patch of the release the install runs)
$__siIoLib = [IO.Path]::Combine($PSScriptRoot, 'SI-UpdaterImageOnly.ps1')
if (Test-Path -LiteralPath $__siIoLib) { . $__siIoLib }
# DATA-SI3-B011: the updater's settings from the database (Get-SIUpdaterSetting): the code the image carries (/si), else this checkout's
foreach ($__siPa in @('/si/engine/_shared/SI-ProAutomation.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-ProAutomation.ps1'))) { if (-not (Get-Command -Name Get-SIUpdaterSetting -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $__siPa)) { . $__siPa } }
# DATA-SI3-030: the install's recorded edition (cfg.InstallState 'Edition'), one seam
foreach ($__siEd in @('/si/engine/_shared/SI-InstallEdition.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-InstallEdition.ps1'))) { if (-not (Get-Command -Name Get-SILicenceHere -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $__siEd)) { . $__siEd } }
# the ONE opt-in rule (framework PRO-COMMUNITY-SAME): the code the image carries (/si), else this checkout's
foreach ($__siConn in @('/si/engine/_shared/SI-InvardiaConnect.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-InvardiaConnect.ps1'))) { if (-not (Get-Command -Name Test-SIInvardiaConnect -ErrorAction SilentlyContinue) -and (Test-Path -LiteralPath $__siConn)) { . $__siConn } }

function Resolve-SIUpdaterUpdateRoute {
    <#
        PURE. Which MANIFEST ADDRESS this install asks -- the only thing that differs between the editions (framework
        PRO-COMMUNITY-SAME). Returns @{ Route ('invardia' | 'community'); Reason }:
          * a licence is installed (SI-License in the install's Key Vault; -HasLicence = Get-SIUpdaterInstalledLicence: at a Community
            install without its yes only one that counts here)              -> 'invardia': the install route, with the install key;
          * no licence, and the install IS the Community edition -- its recorded edition (-Edition: cfg.InstallState
            'Edition'; DATA-SI3-030: never a tag, never the job's environment)
                                                                            -> 'community': Invardia's anonymous Community route;
          * otherwise (a Pro install whose licence is not there yet)        -> 'invardia': it waits for its licence (INSTALL-1),
            never takes the Community package.
        The step set follows the licence, never which files the image carries. -Source: the setting SI_Updater_Source (the
        install's database; DATA-SI3-B011 -- never the job's SI_UPDATER_SOURCE): 'community' on an install with no licence that
        is not recorded Pro takes the Community route, 'invardia' the install route; not set = the rules above.
        3.1.122: -LicenceNotKnown = the licence could not be READ, which is not "no licence" but not known: the recorded edition alone
        decides; none known, or an edition that says Community while the install asked the install route before (-Channel) = Route '',
        and nothing is updated in this run. The Community route never comes from a failed read.
    #>
    param([bool]$HasLicence, [AllowEmptyString()][string]$Edition = '', [AllowEmptyString()][string]$Source = '',
          # whether a licence counts here is NOT KNOWN this run (Get-SIUpdaterInstalledLicence NotKnown)
          [switch]$LicenceNotKnown, [AllowEmptyString()][AllowNull()][string]$Channel = '')
    $ed = "$Edition".Trim().ToLowerInvariant()
    $src = "$Source".Trim().ToLowerInvariant()
    if ($LicenceNotKnown) {
        $lead = 'the licence could not be read'
        if ($ed -eq 'pro') { return [pscustomobject]@{ Route = 'invardia'; Reason = "$lead -- the recorded edition decides (SecurityInsight Pro): Invardia's install route" } }
        if ($ed -eq 'community' -and "$Channel".Trim() -ne 'invardia') { return [pscustomobject]@{ Route = 'community'; Reason = "$lead -- the recorded edition decides (the Community edition): Invardia's Community route for this ring" } }
        return [pscustomobject]@{ Route = ''; Reason = $lead + $(if ($ed -eq 'community') { ', and the recorded edition (Community) does not fit the route this install took before' } else { ', and no recorded edition is known either' }) + ' -- nothing is updated in this run; the next run asks again' }
    }
    if ($HasLicence) { return [pscustomobject]@{ Route = 'invardia'; Reason = 'a licence is installed: Invardia''s install route, with the install key' } }
    if ($ed -eq 'community') { return [pscustomobject]@{ Route = 'community'; Reason = 'the Community edition (the recorded edition), no licence: Invardia''s Community route for this ring' } }
    if ($src -eq 'community' -and $ed -ne 'pro') { return [pscustomobject]@{ Route = 'community'; Reason = 'the update source set for this install (SI_Updater_Source = community), no licence: Invardia''s Community route for this ring' } }
    [pscustomobject]@{ Route = 'invardia'; Reason = $(if ($ed -eq 'pro') { 'SecurityInsight Pro (the recorded edition): Invardia''s install route -- it waits for its licence' } else { 'Invardia''s install route' }) }
}

function Save-SIUpdaterTried {
    <# A run that stopped BEFORE it could look for an update (UpdateState is not written then): when and why, in cfg.InstallState
       'UpdaterTried', so that the mail about a standstill (SI-Guard.ps1 Send-SIUpdaterStillMail) says what happened. Never throws. #>
    param([AllowNull()]$Store, [AllowEmptyString()][string]$Reason, [datetime]$NowUtc = [datetime]::UtcNow)
    if (-not $Store -or -not (Get-Command -Name Save-SIUpdaterInstallStateValue -ErrorAction SilentlyContinue)) { return }
    $why = "$Reason".Trim(); if ($why.Length -gt 300) { $why = $why.Substring(0, 297) + '...' }
    $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'UpdaterTried' -Value ([ordered]@{ atUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); reason = $why } | ConvertTo-Json -Compress)
}

# the one sentence for "it is not known whether a licence counts here" (never "no licence")
$script:SILicenceNotKnownText = 'the licence could not be read, this run stays Community, the next run asks again'

function Get-SIUpdaterInstalledLicence {
    <#
        "Is a licence installed?" for the update's route (3.1.122). One question, asked by the update (Invoke-SIUpdaterFromInvardia)
        and the forced update's check (SI-UpdaterForce.ps1). Returns @{ Installed; Refused; NotKnown; UseKey; Why }. Three answers:
        it counts (Installed), it does not count (Refused, with Why; or there is none), and NOT KNOWN: the vault did not give it, it
        could not be checked, or the tenant could not be proven. Not known at a recorded Community install, with or without its yes: this
        run takes the Community route (an install whose vault cannot be read never loses its updates) unless it took the install route
        before (Resolve-SIUpdaterUpdateRoute -Channel: then nothing is updated in this run), sends no install key, and the next run asks again; nothing is recorded and the edition never changes for it. Never worded as "no licence".
          * Recorded Community (-Edition) and no yes to "Connect this install to Invardia" (-SaidYes): only a licence that COUNTS HERE
            (Get-SILicenceHere: it verifies, valid or in its grace period, and names this tenant). Any other one = Installed $false,
            Refused $true, Why in plain words: the Community route, no key claim, no install key used, nothing sent that identifies it.
          * Every other install -- recorded Pro, no record, a Community install that said yes: a licence text is there = installed, and
            it is not looked at. A Pro install whose licence has expired, is missing or cannot be read keeps its route and its key.
        UseKey: may the forced update's check and the update run's tracking send a stored install key? $false at a recorded Community
        install without its yes and without a licence that counts here -- also when there is no licence at all. The key stays in the vault.
        -Seams: ReadSecret { param($Name) }, TenantId { }, CurrentLicence { } (tests: the verified licence). Reads only. Never throws.
    #>
    param([AllowEmptyString()][string]$Edition = '', [bool]$SaidYes, [System.Collections.IDictionary]$Seams = @{}, [AllowEmptyString()][string]$SIRoot = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $com = ("$Edition".Trim() -ieq 'community'); $look = ($com -and -not $SaidYes)
    $out = { param($i, $w = '') [pscustomobject]@{ Installed = [bool]$i; Refused = [bool]"$w"; NotKnown = $false; UseKey = [bool]($i -or -not $look); Why = "$w" } }
    $unk = { param($w) [pscustomobject]@{ Installed = $false; Refused = $false; NotKnown = $true; UseKey = [bool](-not $com); Why = "$w" } }
    if (-not $Seams -or -not $Seams['ReadSecret']) { return (& $out $false) }
    $licText = ''
    try { $licText = "$(& $Seams.ReadSecret 'SI-License')".Trim() } catch { return (& $unk ('the Key Vault did not give it: {0}' -f ("$($_.Exception.Message)" -split "`n")[0])) }
    if (-not $licText) { return (& $out $false) }
    if (-not $look) { return (& $out $true) }
    if ($licText -eq '-') { return (& $out $false) }   # a cleared secret: no licence
    try {
        if ($Seams['CurrentLicence']) { $licNow = & $Seams.CurrentLicence }
        else {
            if (-not (Get-Command -Name Get-SILicense -ErrorAction SilentlyContinue)) {
                foreach ($c in @($(if ($SIRoot) { [IO.Path]::Combine($SIRoot, 'engine', 'SI-FeatureCatalog.ps1') }), '/si/engine/SI-FeatureCatalog.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', 'SI-FeatureCatalog.ps1'))) { if ($c -and (Test-Path -LiteralPath $c)) { . $c; break } }
            }
            $licNow = Get-SILicense -SecretText $licText -Now $NowUtc
        }
        $licTid = ''; if ($Seams['TenantId']) { try { $licTid = [string](& $Seams.TenantId) } catch { $licTid = '' } }
        $here = Get-SILicenceHere -License $licNow -TenantId $licTid
        if ($here.Counts) { return (& $out $true) }
        if ($here.NotKnown) { return (& $unk $here.Why) }
        & $out $false $here.Why
    } catch { & $unk 'it could not be checked' }
}

function Test-SIUpdaterInvardiaConnected {
    <# Is this install connected to Invardia (framework PRO-COMMUNITY-SAME, opt-in)? The install route = yes (Pro, as before);
       the Community route = only when the setting SI_Invardia_Connect says yes (DATA-SI3-030: the database only -- not set or
       not readable = NOT connected). One rule: engine\_shared\SI-InvardiaConnect.ps1. -Get: accepted, never read. Never throws. #>
    param([Parameter(Mandatory)][string]$Route, [scriptblock]$Get, [AllowNull()]$Value = $(if (Get-Command -Name Get-SIUpdaterSetting -ErrorAction SilentlyContinue) { Get-SIUpdaterSetting -Name 'SI_Invardia_Connect' } else { $null }))
    try {
        if (-not (Get-Command -Name Test-SIInvardiaConnect -ErrorAction SilentlyContinue)) {
            foreach ($c in @('/si/engine/_shared/SI-InvardiaConnect.ps1', [IO.Path]::Combine($PSScriptRoot, '..', '..', '..', 'engine', '_shared', 'SI-InvardiaConnect.ps1'))) { if (Test-Path -LiteralPath $c) { . $c; break } }
        }
        return [bool](Test-SIInvardiaConnect -Edition $(if ($Route -eq 'community') { 'community' } else { 'pro' }) -Value $Value)
    } catch { return ($Route -ne 'community') }
}

function Get-SIUpdaterInstallEdition {
    <# The install's recorded edition (DATA-SI3-030): the row cfg.InstallState 'Edition' through -Store (default the updater's
       own database store), 'community' / 'pro', '' when none or it cannot be read. A resource group tag is a LABEL and is never
       read for this. -SubscriptionId / -ResourceGroup: accepted for the callers. Never throws. #>
    param([string]$SubscriptionId, [string]$ResourceGroup, $Store = $script:SIUpdaterProStore)
    try {
        if (-not $Store -or -not (Get-Command -Name Get-SIRecordedEdition -ErrorAction SilentlyContinue)) { return '' }
        [string](Get-SIRecordedEdition -Store $Store).Edition
    } catch { '' }
}

function Get-SIUpdaterEditionKnown {
    <# The recorded edition, and whether it could be READ (#1845): '' is "no edition recorded" only when the row was read; a read
       that failed is not known (NotKnown $true, Why) and no install key may be sent on it. No database store = nothing to read,
       as before. -Seams (tests): Edition { }; EditionRow { } (throws = the read failed). Never throws. #>
    param([string]$SubscriptionId, [string]$ResourceGroup, $Store, [hashtable]$Seams = @{})
    $o = { param($e, $n, $w) [pscustomobject]@{ Edition = $e; NotKnown = $n; Why = $w } }
    $ed = if ($Seams['Edition']) { [string](& $Seams.Edition) } elseif (-not (Get-Module -Name Pester)) { [string](Get-SIUpdaterInstallEdition -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Store $Store) } else { '' }
    if ($ed) { return (& $o $ed $false '') }
    $row = if ($Seams['EditionRow']) { $Seams.EditionRow } elseif (-not (Get-Module -Name Pester) -and $Store -and $Store.Invoke -and (Get-Command -Name Read-SIRecordedEditionRow -ErrorAction SilentlyContinue)) { { Read-SIRecordedEditionRow -Store $Store } } else { $null }
    if (-not $row) { return (& $o '' $false '') }
    try { $ed = "$(& $row)".Trim().ToLowerInvariant(); if ($ed -notin 'community', 'pro') { $ed = '' }; & $o $ed $false '' }
    catch { & $o '' $true ('the recorded edition could not be read: {0}' -f (("$($_.Exception.Message)" -split "`n")[0])) }
}

function Get-SIUpdaterPostRollOutcome {
    <#
        PURE. What a code roll's post-roll result means (Invoke-SIUpdaterInvardia, after Invoke-SIUpdaterInvardiaPostRoll):
          PostRollFailed  the post-roll answered an error (the run fails with it)
          SecondPass      the post-roll succeeded AND moved the updater onto the release (SelfAction 'rolled') -- the second
                          update starts at the end of this run (#1262); never after a failed post-roll
          ClearResume     #1406: a resume (-ResumeTries > 0) whose post-roll succeeded -- its count is cleared
          FailResume      #1406: a resume tried 2+ times whose post-roll failed -- the failure 'resume'
        The first two are the chain of before, unchanged; the resume outcome stands beside it.
    #>
    param([int]$PostCode, [string]$SelfAction = '', [int]$ResumeTries = 0)
    $failed = ($PostCode -ne 0)
    [pscustomobject]@{
        PostRollFailed = $failed
        SecondPass     = ((-not $failed) -and ("$SelfAction" -eq 'rolled'))
        ClearResume    = (($ResumeTries -gt 0) -and -not $failed)
        FailResume     = (($ResumeTries -ge 2) -and $failed)
    }
}

function Get-SIUpdaterOldParts {
    <#
        3.1.122: which parts of the install do NOT run release -Version, from their own version marks (invardia-code-version): -Parts =
        @{ Part (web | mcp | updater); Resource (ARM shape, $null = the install has none) }. PURE. Returns @{ Short; Text }: Short =
        'old since 2026-12-22: web 3.1.121, mcp 3.1.121' for the update state row (at most 90 characters; the web app says it in full,
        UpdateStateReader.cs OldPartsText), Text = the sentence of the report. -SinceUtc: when the engine jobs moved to -Version.
        No part has an older mark (a last step after the images failed) = 'web' without a version.
    #>
    param([Parameter(Mandatory)][string]$Version, [object[]]$Parts = @(), $SinceUtc = $null, [int]$Attempts = 0, [string]$Why = '')
    $names = @{ web = 'the web app'; mcp = 'the MCP server'; updater = 'the updater' }; $old = @()
    foreach ($p in @($Parts | Where-Object { $_ -and $_.Resource })) {
        $v = "$(Get-SIUpdaterJobMark -Job $p.Resource -Name 'invardia-code-version')".Trim()
        if ($v -cne $Version) { $old += [pscustomobject]@{ Part = [string]$p.Part; Version = $(if ($v -match '^\d+(\.\d+){1,3}$') { $v } else { '' }) } }
    }
    $since = if ($SinceUtc) { ([datetime]$SinceUtc).ToUniversalTime() } else { $null }; $inv = [Globalization.CultureInfo]::InvariantCulture
    if (-not $old.Count) { $old = @([pscustomobject]@{ Part = 'web'; Version = '' }); $say = 'the web app runs the new images, but a last step of its update did not finish' }
    else { $say = (@($old | ForEach-Object { '{0} is still on {1}' -f $names[$_.Part], $(if ($_.Version) { $_.Version } else { 'an older version' }) }) -join ', ') }
    [pscustomobject]@{
        Short = 'old{0}: {1}' -f $(if ($since) { ' since ' + $since.ToString('yyyy-MM-dd', $inv) } else { '' }), (@($old | ForEach-Object { "$($_.Part) $($_.Version)".Trim() }) -join ', ')
        Text  = '{0}{1}: the engine runs {2}, and the update was tried {3} times; every update run tries the missing part again. {4}' -f $say, $(if ($since) { ' since ' + $since.ToString('yyyy-MM-dd HH:mm', $inv) + 'Z' } else { '' }), $Version, $Attempts, $Why
    }
}

function Get-SIUpdaterInvardiaCodeDecision {
    <#
        PURE. A verified CODE manifest result against what the jobs run. Returns @{ Act; Applied; Hold; Reason }:
          * update / current naming the version the jobs run       -> nothing to roll; the sequence counts as applied;
          * update naming another version:
              - minFromVersion above the running version            -> HOLD (an intermediate release is needed first);
              - LOWER than the running version and nothing applied from Invardia yet -> HOLD (forward-only until the first
                Invardia release is applied; after that a lower version with a HIGHER sequence is the vendor's deliberate rollback);
              - LOWER than the running version while the jobs run a release of a pre-release WAVE (-AppliedWave, CR3 #657) and
                the manifest is the ring's own (no wave)                -> keep it: an install is never moved back by the end
                of a wave; it follows its ring again once the ring reaches its version;
              - LOWER than the running version (else the last applied one) and the SIGNED manifest carries no
                "rollback": true                                    -> REFUSED (Refused, Code si-upd-0809; #1677, ROLLBACK-MARK-1);
              - otherwise                                           -> roll it.
    #>
    # -Recorded (#1406): the release the install RECORDS as installed (the si-installed tag, written only at the END of an
    # update). The jobs on a version the record does not reach = an update to it was stopped part-way (live 2026-11-26: jobs on
    # 3.1.51, the record on 3.1.43.5, the steps after the roll never ran) -- the update is FINISHED now, never "already runs".
    param([Parameter(Mandatory)]$Result, [AllowEmptyString()][string]$Deployed, [long]$AppliedSequence = -1, [AllowEmptyString()][string]$AppliedWave = '',
          [AllowEmptyString()][AllowNull()][string]$Recorded = '',
          # #1677: the version this updater last applied (state.code.appliedVersion) -- compared only when the jobs' version is unknown
          [AllowEmptyString()][AllowNull()][string]$AppliedVersion = '',
          # #1677: the jobs' image-tag version alone (never via the record) and the version a signed rollback came from
          # (state.code.rolledBackFrom) -- together the only proof that a higher record is stale
          [AllowEmptyString()][AllowNull()][string]$TagVersion = '', [AllowEmptyString()][AllowNull()][string]$RolledBackFrom = '',
          # #1726: the number applied OF THE RING the manifest is for (-1 = none); not given = -AppliedSequence. Only "was this very release
          # applied already" reads it: after a ring change the last applied number is another ring's and may be higher
          [AllowNull()]$RingAppliedSequence = $null,
          # 3.1.122: the version whose web app / post-roll step failed after its engine jobs were rolled (state.code.resumeVersion): it IS
          # applied, but not finished -- the update is finished by the next run, counted like every other resume (#1406)
          [AllowEmptyString()][AllowNull()][string]$UnfinishedVersion = '')
    $no ={ param($why, $applied = $false, $hold = '') [pscustomobject]@{ Act = $false; Applied = $applied; Hold = $hold; Reason = $why } }
    if ($Result.Action -notin @('update', 'current')) { return (& $no $Result.Reason) }
    $v = [string]$Result.Version
    if ($Deployed -and (Compare-SIInvardiaVersion $v $Deployed) -eq 0) {
        $rec = "$Recorded".Trim()
        if ($rec -match '^\d+(?:\.\d+){1,3}$' -and (Compare-SIInvardiaVersion $rec $v) -lt 0) {
            # (review) an IMAGE-ONLY patch of the recorded release (3.1.52 -> 3.1.52.1: the same first three parts) is never
            # finished by a full update -- its own short path tries it again (SEC-LANE-1)
            $p3 = { param($x) (@("$x".Split('.')) | Select-Object -First 3) -join '.' }
            $imageOnlyDiff = (@("$v".Split('.')).Count -ge 4) -and ((& $p3 $v) -eq (& $p3 $rec))
            # (review) finished at most ONCE per sequence: a sequence already applied whose record still lags (the record /
            # tag write failed) is never rolled again and again -- said as a problem instead (never silent)
            $done = ($(if ($null -ne $RingAppliedSequence) { [long]$RingAppliedSequence } else { $AppliedSequence }) -ge [long]$Result.Sequence)
            # (applied = its database step and its engine jobs are done: only the web app, the MCP server and the updater are missing)
            $webOnly = [bool]($done -and "$UnfinishedVersion".Trim() -and (Compare-SIInvardiaVersion ("$UnfinishedVersion".Trim()) $v) -eq 0); if ($webOnly) { $done = $false }
            if (-not $imageOnlyDiff -and -not $done) {
                return [pscustomobject]@{ Act = $true; Applied = $false; Hold = ''; Resume = $true; WebOnly = $webOnly; RecordLags = $false
                                          Reason = ("the jobs run {0} but the update to it did not finish (the install records {1} as installed) -- the update is finished now: the steps after the roll run again and {0} is recorded" -f $v, $rec) }
            }
            if ($done -and -not $imageOnlyDiff) {
                return [pscustomobject]@{ Act = $false; Applied = $true; Hold = ''; Resume = $false; RecordLags = $true
                                          Reason = ("the jobs run {0} (sequence {1} applied) but the install still records {2} as installed: the record could not be written -- it is not rolled again; the record is written by the next update that installs a release" -f $v, $Result.Sequence, $rec) }
            }
        }
        return (& $no ("the jobs run {0} already (sequence {1})" -f $v, $Result.Sequence) $true)
    }
    if ($Result.Action -eq 'current') { return (& $no $Result.Reason) }
    $min = if ($Result.Manifest.PSObject.Properties['minFromVersion']) { "$($Result.Manifest.minFromVersion)".Trim() } else { '' }
    # jobs whose version could not be read: the highest version the install itself knows of decides (nothing known = held below)
    $minFrom = if ($Deployed) { $Deployed } elseif ($min) { Get-SIUpdaterHighestVersion -Versions @($AppliedVersion, $Recorded, $TagVersion) } else { '' }
    if ($min -and $minFrom -and (Compare-SIInvardiaVersion $minFrom $min) -lt 0) {
        $h = "HELD: {0} needs at least {1} installed first; {2} {3}" -f $v, $min, $(if ($Deployed) { 'the jobs run' } else { 'which version the jobs run could not be read, and this install records' }), $minFrom
        return (& $no $h $false $h)
    }
    if ($Deployed -and (Compare-SIInvardiaVersion $v $Deployed) -lt 0 -and $AppliedSequence -lt 0) {
        $h = "HELD: Invardia names {0}, older than the {1} the jobs run, and no Invardia release has been applied here yet -- the updater never moves the jobs backward on a first manifest" -f $v, $Deployed
        return (& $no $h $false $h)
    }
    $mWave = if ($Result.PSObject.Properties['Wave']) { "$($Result.Wave)".Trim() } else { '' }
    if ("$AppliedWave".Trim() -and -not $mWave -and $Deployed -and (Compare-SIInvardiaVersion $v $Deployed) -lt 0) {
        return (& $no ("this install keeps {0} from the pre-release wave '{1}': ring {2} names {3}, and an install is never moved back -- it follows its ring again once the ring reaches {0}" -f $Deployed, "$AppliedWave".Trim(), $Result.Ring, $v))
    }
    # framework UPDATE-1.2 / ROLLBACK-MARK-1 (#1677): an OLDER version is installed ONLY when the SIGNED manifest carries
    # "rollback": true -- a higher sequence alone is never a rollback. Compared with the HIGHEST of what the jobs run, the
    # version this updater last applied and the release the install records (si-installed); none of them known = nothing is
    # installed (fail closed: a hold with the reason, asked again on the next run).
    # FAIL SAFE: the record (and the jobs' version read from it) is set aside ONLY when it is proven stale -- a SIGNED rollback
    # was applied from exactly that record (-RolledBackFrom, written with appliedVersion in the same save) AND the jobs' image
    # tags (-TagVersion, never read via the record) run the applied release. Any other mismatch keeps the highest: a forward
    # release is then refused visibly (si-upd-0809), never an install moved down.
    $appNum = ConvertTo-SIUpdaterVersionText $AppliedVersion; $recNum = ConvertTo-SIUpdaterVersionText $Recorded
    $depNum = ConvertTo-SIUpdaterVersionText $Deployed; $tagNum = ConvertTo-SIUpdaterVersionText $TagVersion; $rbNum = ConvertTo-SIUpdaterVersionText $RolledBackFrom
    $vers = @($Deployed, $AppliedVersion, $Recorded, $TagVersion)
    if ($appNum -and $AppliedSequence -ge 0 -and $recNum -and $rbNum -and $tagNum -and
        (Compare-SIInvardiaVersion $rbNum $recNum) -eq 0 -and (Compare-SIInvardiaVersion $tagNum $appNum) -eq 0) {
        $vers = @($(if ($depNum -and (Compare-SIInvardiaVersion $depNum $recNum) -ne 0) { $Deployed }), $AppliedVersion, $TagVersion)
    }
    $from = Get-SIUpdaterHighestVersion -Versions $vers
    if (-not $from) {
        $h = "HELD: Invardia names {0} (sequence {1}), but the version this install runs could not be read (the jobs, the last applied release and the install's record) -- nothing is installed until it can be read; the next run checks again" -f $v, $Result.Sequence
        return [pscustomobject]@{ Act = $false; Applied = $false; Hold = $h; Reason = $h; Unknown = $true }
    }
    $older = ((Compare-SIInvardiaVersion $v $from) -lt 0)
    if ($older -and -not (Test-SIUpdaterSignedRollbackMark -Manifest $Result.Manifest)) {
        return [pscustomobject]@{ Act = $false; Applied = $false; Hold = ''; Refused = $true; Code = 'si-upd-0809'
                                  Reason = ("Invardia names {0} (sequence {1}), older than the {2} this install runs, and its signed manifest does not mark it as a rollback -- the install stays on {2}" -f $v, $Result.Sequence, $from) }
    }
    # RolledBackFrom (#1677): a signed rollback's from-version, recorded with the applied release when the roll succeeds
    [pscustomobject]@{ Act = $true; Applied = $false; Hold = ''; RolledBackFrom = $(if ($older) { $from } else { '' }); Reason = $(if ($older) { "the vendor rolls back to $v (sequence $($Result.Sequence), signed rollback)" } else { $Result.Reason }) }
}

function Test-SIUpdaterSignedRollbackMark {
    <#
        PURE. #1677 (framework ROLLBACK-MARK-1): does the VERIFIED manifest -Manifest (decoded from the signed bytes:
        Request-SIInvardiaManifest's Result.Manifest, or the Community route's manifest built from the verified entry) carry
        "rollback": true? Only a JSON boolean true counts -- "true", 1, a missing field or $null = no mark. Never read from the
        answer's unsigned fields or from a local setting.
    #>
    param([AllowNull()]$Manifest)
    if ($null -eq $Manifest) { return $false }
    # the key is exactly "rollback" (case-sensitive): "Rollback" / "ROLLBACK" are other fields and never a mark
    $p = $null; $found = $false
    if ($Manifest -is [System.Collections.IDictionary]) {
        foreach ($k in @($Manifest.Keys)) { if ([string]::Equals([string]$k, 'rollback', [StringComparison]::Ordinal)) { $p = $Manifest[$k]; $found = $true; break } }
    } else {
        foreach ($pp in @($Manifest.PSObject.Properties)) { if ([string]::Equals($pp.Name, 'rollback', [StringComparison]::Ordinal)) { $p = $pp.Value; $found = $true; break } }
    }
    if (-not $found) { return $false }
    (($p -is [bool]) -and $p)
}

function Test-SIUpdaterSecurityPass {
    <#
        PURE. #1722 (framework UPDATE-1.6 (g); owner decision 6d1ec645-6afb-f111-98e5-000d3abb1c90, 2026-12-19: "Yes, security releases
        install anyway"). With updates switched off, may the VERIFIED code result -Result go on? The updater checks this itself, on the
        signed bytes, whatever Invardia served:
          * the signed manifest says lane "security" (exactly; Get-SIInvardiaManifestLane)                  -> Pass, Kind 'security';
          * the signed manifest carries "rollback": true (Test-SIUpdaterSignedRollbackMark) AND the install runs the version it took
            as a security release (-SecurityVersion, the state's code.securityVersion), or an image patch of it (the same x.y.z)
                                                                                                          -> Pass, Kind 'rollback';
          * anything else (no mark, a rollback while it runs a version it did not take as a security release) -> no Pass.
        Holds (a manual step, a minimum version, a customer's block) are decided after this, as always. Returns @{ Pass; Kind; Why }.
    #>
    param([AllowNull()]$Result, [AllowEmptyString()][AllowNull()][string]$Running = '', [AllowEmptyString()][AllowNull()][string]$SecurityVersion = '')
    $no = { param($w) [pscustomobject]@{ Pass = $false; Kind = ''; Why = $w } }
    if ($null -eq $Result -or -not $Result.PSObject.Properties['Manifest'] -or $null -eq $Result.Manifest) { return (& $no 'no signed manifest') }
    if ((Get-SIInvardiaManifestLane $Result.Manifest) -ceq 'security') { return [pscustomobject]@{ Pass = $true; Kind = 'security'; Why = ('{0} is a security release (its signed manifest says so)' -f $Result.Version) } }
    if (-not (Test-SIUpdaterSignedRollbackMark -Manifest $Result.Manifest)) { return (& $no ('{0} is a feature release' -f $Result.Version)) }
    $sec = "$SecurityVersion".Trim(); $runCode = Get-SIInvardiaCodeOf $Running
    if ($sec -and $runCode -and $runCode -eq (Get-SIInvardiaCodeOf $sec)) {
        return [pscustomobject]@{ Pass = $true; Kind = 'rollback'; Why = ('{0} is the signed rollback from the security release {1} this install took' -f $Result.Version, $sec) }
    }
    & $no ('{0} is a rollback, and this install does not run a version it took as a security release{1}' -f $Result.Version, $(if ($Running) { " (it runs $Running)" } else { '' }))
}

function Get-SIUpdaterUnknownHoldCount {
    <# PURE. #1677: the number of this version-unknown hold in a row -- the count in the run before's hold ('HELD (check N in a
       row): ...') plus one; 1 when the run before held for anything else or not at all. #>
    param([AllowNull()][AllowEmptyString()][string]$PreviousHold)
    $m = [regex]::Match("$PreviousHold", '^HELD \(check ([0-9]{1,6}) in a row\): .*the version this install runs could not be read')
    if ($m.Success) { [int]$m.Groups[1].Value + 1 } else { 1 }
}

function ConvertTo-SIUpdaterVersionText {
    <# PURE. #1677: the numeric release a version text names ('3.1.90', 'v3.1.90', '3.1.90-dev' -> '3.1.90'); '' when it names
       none. A suffix never makes a version read LOWER than its number. #>
    param([AllowNull()][AllowEmptyString()][string]$Version)
    $m = [regex]::Match("$Version".Trim(), '^v?([0-9]{1,12}(?:\.[0-9]{1,12}){1,5})(?![0-9.])')
    if ($m.Success) { $m.Groups[1].Value } else { '' }
}

function Get-SIUpdaterHighestVersion {
    <# PURE. #1677: the highest of -Versions that names a release (ConvertTo-SIUpdaterVersionText); '' when none does. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Versions)
    $best = ''
    foreach ($x in @($Versions)) {
        $n = ConvertTo-SIUpdaterVersionText ([string]$x)
        if ($n -and (-not $best -or (Compare-SIInvardiaVersion $n $best) -gt 0)) { $best = $n }
    }
    $best
}

function Resolve-SIUpdaterInvardiaRing {
    <#
        The install's OWN ring (UPDATE-1.7). On the install route it is only said beside Invardia's (RING-AUTHORITY-1: Invardia's
        record decides, Resolve-SIInvardiaRingAuthority); on the anonymous Community route it is the ring. Returns
        @{ Ring (0..3 or $null); Source; Reason }:
          1. the ring recorded for the install (cfg.InstallState 'Ring'; the admin's 'Update ring' setting is recorded
             there first, a ring read from the resource-group name never replaces a recorded one);
          2. else the admin's 'Update ring' setting (SI_UpdateRing in the database);
          3. else -DefaultRing (0-3; the Community route's 3, for an install that never recorded one);
          4. else none -> no pull is made, and Reason says why in plain words.
        DATA-SI3-B011 (framework DATA-IN-SQL-1): the job's environment is NEVER read -- an SI_UPDATER_RING left on an older
        job has no effect (the move recorded it in cfg.InstallState before this release rolled). Rings 0-3 for both editions
        (PRO-COMMUNITY-SAME). -Channel: the route recorded with the ring. Never throws.
        -RecordedRing: the tests' seam for the recorded ring (Seams.InstallRing) -- given, it stands for cfg.InstallState 'Ring'
        and no store is read; a value that is not 0-3 = no ring, said in plain words.
        -OverRecord: the Community route -- the 'Update ring' setting counts also over a ring left from Invardia's record.
    #>
    param($Store, [string]$ResourceGroup = '', [int]$DefaultRing = -1, [string]$Channel = 'invardia', [AllowNull()]$RecordedRing, [switch]$OverRecord)
    $out = { param($r, $src, $why) [pscustomobject]@{ Ring = $r; Source = $src; Reason = $why } }
    if ($PSBoundParameters.ContainsKey('RecordedRing') -and $null -ne $RecordedRing -and "$RecordedRing".Trim() -ne '') {
        $t = "$RecordedRing".Trim()
        if ($t -match '^[0-3]$') { return (& $out ([int]$t) 'install' ("ring {0} (recorded for this install)" -f $t)) }
        return (& $out $t '' (Get-SIInvardiaNoRingReason -Ring $t))   # (not a ring: passed on as it is, so every later step says which value it was -- no pull is made)
    }
    if ($Store -and (Get-Command -Name Invoke-SIRecordInstallRing -ErrorAction SilentlyContinue)) {
        try {
            # no ring of its own: records the 'Update ring' setting's ring (or the group name's) when none is recorded yet
            $rec = Invoke-SIRecordInstallRing -Store $Store -Ring $null -RingSource updater -OverRecord:$OverRecord -ResourceGroupName $ResourceGroup -Channel $Channel -SetBy 'caj-si-updater'
            if ($rec.Written -or $rec.Reason -like 'the update ring could not be recorded*') { Write-UpdLog ("update ring: {0}" -f $rec.Reason) }
        } catch { Write-UpdLog ("update ring: could not be recorded ({0})" -f $_.Exception.Message) }
    }
    if ($Store -and (Get-Command -Name Read-SIInstallRing -ErrorAction SilentlyContinue)) {
        $row = $null; try { $row = Read-SIInstallRing -Store $Store } catch { $row = $null }
        if ($row -and $null -ne $row.Ring) { return (& $out ([int]$row.Ring) 'install' ("ring {0} (recorded for this install{1})" -f $row.Ring, $(if ($row.SetBy) { " by $($row.SetBy)" } else { '' }))) }
    }
    if ($Store -and (Get-Command -Name Read-SIUpdateRingSetting -ErrorAction SilentlyContinue)) {
        $set = $null; try { $set = Read-SIUpdateRingSetting -Store $Store } catch { $set = $null }
        if ($null -ne $set -and [int]$set -ge 0 -and [int]$set -le 3) { return (& $out ([int]$set) 'setting' ("ring {0} (the Update ring setting)" -f $set)) }
    }
    if ($DefaultRing -ge 0 -and $DefaultRing -le 3) { return (& $out $DefaultRing 'default' ("ring {0} (none recorded for this install -- the default ring of the Community route)" -f $DefaultRing)) }
    & $out $null '' (Get-SIInvardiaNoRingReason -Ring $null)
}

function Get-SIUpdaterRecordedRing {
    <# DATA-SI3-B011. The ring for a step that asks with it (the forced update, the shared image update): the ring Invardia gave this
       install (Read-SIInvardiaGivenRing); an install recorded as Community: its own. $null = none, or it could not be read: the step
       then asks nothing. Never the job's environment. Never throws. #>
    param($Store)
    if (-not $Store) { return $null }
    try { return (Read-SIInvardiaGivenRing -Store $Store -OwnForCommunity) } catch { return $null }
}

function Get-SIUpdaterLastInvardiaRing {
    <# The last ring Invardia gave this install (0-3), or $null: what the database says (Read-SIInvardiaGivenRing), else -- the
       database can not be read, or holds none yet -- the update state in the Key Vault, when Invardia's record was the source of
       the last check. Never throws. #>
    param($Store, $State)
    if ($Store) { try { $r = Read-SIInvardiaGivenRing -Store $Store; if ($null -ne $r) { return [int]$r } } catch { Write-UpdLog ('update ring: the last ring Invardia gave could not be read from the database ({0}) -- the update state is asked' -f $_.Exception.Message) } }
    if ($State -and "$($State['ringSource'])" -ceq 'record' -and "$($State.code.lastRing)".Trim() -match '^[0-3]$') { return [int]"$($State.code.lastRing)".Trim() }
    $null
}

function Get-SIUpdaterClaimAgainTakeSql {
    <# The web app's one-shot request (Settings > Updates, 'claim it again'): TAKEN in one statement -- read and removed together. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.InstallState') IS NULL
    SELECT CAST(0 AS int) AS Taken, CAST(NULL AS nvarchar(256)) AS RequestedBy, CAST(NULL AS datetime2(0)) AS RequestedAt;
ELSE
BEGIN
    DECLARE @t TABLE (UpdatedBy NVARCHAR(256) NULL, UpdatedAt DATETIME2(0) NULL);
    DELETE FROM cfg.InstallState OUTPUT deleted.UpdatedBy, deleted.UpdatedAt INTO @t WHERE Name = N'InstallKeyClaimAgain';
    SELECT CAST(COUNT(*) AS int) AS Taken, MAX(UpdatedBy) AS RequestedBy, MAX(UpdatedAt) AS RequestedAt FROM @t;
END
'@
}

function Get-SIUpdaterManualStepTakeSql {
    <# DATA-SI3-B011. The Admin's manual-step acceptance (cfg.ConfigApproval, Kind 'update-manual-step', State 'approved', not
       expired) TAKEN in one statement: marked 'applied' and returned (who asked, who approved, the payload). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.ConfigApproval') IS NULL
    SELECT CAST(NULL AS bigint) AS ApprovalId, CAST(NULL AS nvarchar(max)) AS PayloadJson, CAST(NULL AS nvarchar(256)) AS RequestedBy, CAST(NULL AS nvarchar(256)) AS DecidedBy WHERE 1 = 0;
ELSE
BEGIN
    DECLARE @t TABLE (ApprovalId BIGINT, PayloadJson NVARCHAR(MAX), RequestedBy NVARCHAR(256), DecidedBy NVARCHAR(256));
    UPDATE cfg.ConfigApproval SET State = N'applied', OutcomeText = N'taken by the updater'
    OUTPUT inserted.ApprovalId, inserted.PayloadJson, inserted.RequestedBy, inserted.DecidedBy INTO @t
    WHERE Kind = N'update-manual-step' AND State = N'approved' AND ExpiresUtc > SYSUTCDATETIME();
    SELECT ApprovalId, PayloadJson, RequestedBy, DecidedBy FROM @t;
END
'@
}

function ConvertFrom-SIUpdaterManualStepPayload {
    <# PURE. The rows' payloads ({"kind":"code"|"templates","sequence":n}) -> @{ code; templates } (-1 = nothing accepted),
       the same shape ConvertFrom-SIUpdaterManualStepAccept returns. A payload that does not parse is ignored. #>
    param([AllowEmptyCollection()][object[]]$Payloads = @())
    $h = ConvertFrom-SIUpdaterManualStepAccept ''
    foreach ($p in @($Payloads)) {
        $o = $null; try { $o = [string]$p | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        if (-not $o -or -not $o.PSObject.Properties['kind'] -or -not $o.PSObject.Properties['sequence']) { continue }
        $k = ([string]$o.kind).Trim().ToLowerInvariant(); if ($k -eq 'community') { $k = 'code' }
        $n = [long]-1; if ($k -in 'code', 'templates' -and [long]::TryParse([string]$o.sequence, [ref]$n) -and $n -ge 0) { $h[$k] = $n }
    }
    $h
}

function Receive-SIUpdaterManualStepAccept {
    <#
        DATA-SI3-B011. 'ACCEPT THE MANUAL STEP' -- a one-shot acceptance an Admin gave on Settings > Updates (a cfg.ConfigApproval
        row, Kind update-manual-step, with who approved it). TAKEN here (marked applied in the same statement), so it is used
        once whatever the update then does. Returns @{ Accept = @{ code; templates }; Reason }. A row that cannot be taken =
        nothing accepted (the hold stays). Never throws; never the job's environment.
    #>
    param($Store)
    $res = [pscustomobject]@{ Accept = (ConvertFrom-SIUpdaterManualStepAccept ''); Reason = '' }
    if (-not $Store -or -not $Store.Invoke) { return $res }
    try {
        $rows = @(& $Store.Invoke (Get-SIUpdaterManualStepTakeSql) ([ordered]@{}) 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { return $res }
        $g = { param($row, $n) if ($row -is [System.Collections.IDictionary]) { $row[$n] } elseif ($row.PSObject.Properties[$n]) { $row.$n } else { $null } }
        $res.Accept = ConvertFrom-SIUpdaterManualStepPayload -Payloads @($rows | ForEach-Object { & $g $_ 'PayloadJson' })
        $who = @($rows | ForEach-Object { $d = [string](& $g $_ 'DecidedBy'); if ($d.Trim()) { $d.Trim() } else { [string](& $g $_ 'RequestedBy') } } | Where-Object { $_ } | Select-Object -Unique)
        $res.Reason = 'accepted on the Settings page by {0} (code {1}, templates {2}) -- taken now, used once' -f $(if ($who.Count) { $who -join ', ' } else { 'an Admin' }), $res.Accept['code'], $res.Accept['templates']
    } catch { $res.Reason = ("the acceptance on the Settings page could not be read and taken ({0}) -- the hold stays" -f $_.Exception.Message) }
    $res
}

function Receive-SIUpdaterClaimAgain {
    <#
        'CLAIM THE INSTALL KEY AGAIN' -- a one-shot request, for after Invardia support said so. NEVER throws.
        Returns @{ Asked; By; Reason }. DATA-SI3-B011: the request is a ROW only -- -EnvValue (the job's old
        SI_UPDATER_CLAIM_AGAIN) is accepted for the callers and never read:
          * the web app's request (cfg.InstallState 'InstallKeyClaimAgain', set by an Admin on Settings > Updates) -> TAKEN
            here, read and deleted in one statement, BEFORE any claim. Whatever the claim then answers, the request is gone:
            a refused claim is never asked again by the same request. A request that cannot be taken = NOT asked (no loop).
    #>
    param([AllowEmptyString()][string]$EnvValue, $Store)
    $asked = $false; $by = ''; $why = New-Object System.Collections.Generic.List[string]
    if ($Store) {
        try {
            $row = @(& $Store.Invoke (Get-SIUpdaterClaimAgainTakeSql) ([ordered]@{}) 'reader' | ForEach-Object { $_ }) | Select-Object -First 1
            $get = { param($n) if ($row -is [System.Collections.IDictionary]) { $row[$n] } elseif ($row -and $row.PSObject.Properties[$n]) { $row.$n } else { $null } }
            if ($row -and [int](& $get 'Taken') -gt 0) {
                $who = "$(& $get 'RequestedBy')".Trim()
                $asked = $true
                if (-not $by) { $by = $(if ($who) { $who } else { 'the web app' }) }
                $why.Add(("{0} asked on the Settings page -- the request is taken away now, whatever the claim answers" -f $(if ($who) { $who } else { 'an Admin' })))
            }
        } catch { $why.Add(("the web app's request could not be read and taken away ({0}) -- not claimed again on it" -f $_.Exception.Message)) }
    }
    [pscustomobject]@{ Asked = $asked; By = $by; Reason = ($why -join '; ') }
}

function Invoke-SIUpdaterFromInvardia {
    <#
        One update run -- the same for Pro and Community installs. Returns the exit code (0 = nothing to do / applied / held;
        1 = a step failed). -Seams: tests only (merged over the real REST-backed Key Vault seams; Http / Download / ClaimHttp /
        TenantId / TrustedKeys; the Community route's GetManifest / CommunityTrustedKeys / DownloadPrefix; ReadEdition { } ->
        the install's recorded edition; ReadCommunityState { } -> the earlier Community state row).
    #>
    param([hashtable]$Env = @{}, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [Parameter(Mandatory)][string]$AcrName, [string[]]$Blocked = @(), $Store, [AllowEmptyString()][string]$Deployed,
          [string]$AcceptFingerprint, [string]$SIRoot, [hashtable]$Seams, [string]$Work,
          # #1722 (framework UPDATE-1.6 (g)): the customer switched updates off -- only a release whose SIGNED manifest says lane
          # "security" goes on; nothing is claimed, no template pack is asked for, a feature release is not touched
          [switch]$SecurityOnly)
    $global:SI_UpdaterSecurityRelease = $false
    $get = { param($k) $v = if ($Env.ContainsKey($k)) { $Env[$k] } else { [Environment]::GetEnvironmentVariable($k) }; if ([string]::IsNullOrWhiteSpace($v)) { '' } else { "$v".Trim() } }
    # #1344 THE IMAGE CHECK (SI_UPDATER_MODE = image-check, caj-si-image-check every 15 minutes; SI-UpdaterImageCheck.ps1): the
    # same client asks the same question, and acts ONLY on an image-only release of what runs. Nothing to do = one INFO line,
    # nothing saved (the nightly update's state and its last error stay as they are); its lines are held until it acts.
    $imgCheck = ((& $get 'SI_UPDATER_MODE') -ieq 'image-check')
    if ($imgCheck -and $null -eq $global:SI_UpdaterQuiet -and (Get-Command -Name Start-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Start-SIUpdaterQuiet }
    $icIdle = { param($line) if (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue) { Stop-SIUpdaterQuiet }; $global:SI_ImageCheckIdle = $true; Write-UpdLog $line }
    # CR5 step 1 (#655): the web app, MCP server and updater job are named by the install record this run resolved
    # (Get-SIUpdaterInstallName in Start-SIUpdater.ps1), then today's name -- never a literal here, and (DATA-SI3-043) never
    # the job's variables SI_UPDATER_WEB_APP / _MCP_APP / _JOB_NAME
    $nameOf = { param($role) if (Get-Command -Name Get-SIUpdaterInstallName -ErrorAction SilentlyContinue) { Get-SIUpdaterInstallName -Role $role -Env $Env }
                             else { @{ web = 'ca-si-management'; mcp = 'ca-si-mcp'; updater = 'caj-si-updater' }[$role] } }
    if (-not $SIRoot) { $SIRoot = Find-SIUpdaterInvardiaRoot }
    if (-not $SIRoot) { Write-UpdLog 'updates from Invardia: this updater image does not carry the client -- run the install command of SecurityInsight again, or ask Invardia support'; if (-not $imgCheck) { Save-SIUpdaterTried -Store $Store -Reason 'the update program is not in the image of the job' }; return 1 }
    . ([IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-InvardiaUpdate.ps1'))
    # framework VENDOR-ONLY-PART-1 (4): the vendor part of the code this install takes (Invardia serves it only to its own installs)
    $vendorLib = [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-VendorPart.ps1')
    if (Test-Path -LiteralPath $vendorLib) { . $vendorLib }
    # framework INSTALL-1: a Pro install made without a licence waits for it (Get-SIAssignedLicence), then its parked jobs go on
    $awaitLib = [IO.Path]::Combine($SIRoot, 'engine', '_shared', 'SI-AssignedLicence.ps1')
    if (Test-Path -LiteralPath $awaitLib) { . $awaitLib }
    $vault = & $get 'SI_UPDATER_KEY_VAULT'
    $s = if ($Seams -and $Seams['ReadSecret'] -and $Seams['WriteSecret']) { @{} } else { New-SIInvardiaUpdateSeams -VaultName $vault -Mode Rest -SubscriptionId $SubscriptionId }
    if ($Seams) { foreach ($k in @($Seams.Keys)) { $s[$k] = $Seams[$k] } }
    $base = Get-SIUpdaterBaseUrl
    $now = if ($s['Now']) { ([datetime](& $s.Now)).ToUniversalTime() } else { [datetime]::UtcNow }
    if (-not $Work) { $Work = Join-Path ([IO.Path]::GetTempPath()) ('si-upd-' + [guid]::NewGuid().ToString('N').Substring(0, 8)) }
    New-Item -ItemType Directory -Force -Path $Work | Out-Null

    # #427: every failure of this run is recorded for Invardia's uplink (SI-UpdaterTelemetry.ps1; absent = nothing recorded)
    $fail = { param($step, $text) if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { Add-SIUpdaterFailure -Step $step -Text $text } }
    # #506: the run's stages to Invardia (SI-UpdaterRunTrack.ps1; absent = not tracked, never a failed update)
    $track = { param($what, $a, $b) if (Get-Command -Name Invoke-SIUpdaterTrackHook -ErrorAction SilentlyContinue) { $null = Invoke-SIUpdaterTrackHook -NoKey:([bool]($licHere -and -not $licHere.UseKey)) -What $what -A $a -B $b -Seams $s -Store $Store -Env $Env -Deployed $Deployed -Ring $ringPick.Ring -BaseUrl $base -KeptRun ([string]$state.code['trackRun']) -KeepRun $keepTrack } }
    $stateJson = $null; try { $stateJson = & $s.ReadSecret 'SI-Update-State' } catch { Write-UpdLog ("updates from Invardia: the update state could not be read ({0}) -- starting from none" -f $_.Exception.Message) }
    $state = ConvertFrom-SIInvardiaUpdateState -Json $stateJson
    # #1743 (3): the tracked update run's id is kept in THIS state (code.trackRun) -- written at once, also by the run's end after this
    # function returned (Stop-SIUpdateTrack in Start-SIUpdater.ps1): the closure holds the same state object every later save writes
    $keepTrack = $null
    $wsTrack = $s['WriteSecret']; $toJsonTrack = Get-Command -Name ConvertTo-SIInvardiaUpdateStateJson -CommandType Function -ErrorAction SilentlyContinue
    if ($wsTrack -and $toJsonTrack -and $state.code.Contains('trackRun')) { $keepTrack = { param($Value) $state.code['trackRun'] = "$Value"; $null = & $wsTrack 'SI-Update-State' (& $toJsonTrack -State $state) }.GetNewClosure() }

    # ---- THE MANIFEST ADDRESS (PRO-COMMUNITY-SAME): the only thing that differs between the editions. The licence decides
    # (an installed licence = the install route); without one, the install's recorded edition (cfg.InstallState 'Edition';
    # DATA-SI3-030: never a tag, never the job's environment). Every other step below is the same for both.
    # 3.1.122: at a Community install that did not say yes, a licence that does not count here (expired, another tenant's, not
    # readable) is no licence (Get-SIUpdaterInstalledLicence); a Pro install and one that said yes are asked as before ----
    $edSeams = @{}; if ($s['ReadEdition']) { $edSeams.Edition = $s.ReadEdition }; if ($s['ReadEditionRow']) { $edSeams.EditionRow = $s.ReadEditionRow }
    $edKnown = Get-SIUpdaterEditionKnown -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Store $Store -Seams $edSeams
    $edition = [string]$edKnown.Edition
    # #1845: an edition that could not be READ is not "not Community": no key is sent on it. An install that took the install route
    # before goes on as before (its key is known there already)
    $licHere = if ($edKnown.NotKnown -and [string]$state.channel -ne 'invardia') { [pscustomobject]@{ Installed = $false; Refused = $false; UseKey = $false; NotKnown = $true; Why = [string]$edKnown.Why } }
               else { Get-SIUpdaterInstalledLicence -Edition $edition -SaidYes (Test-SIUpdaterInvardiaConnected -Route 'community') -Seams $s -SIRoot $SIRoot -NowUtc $now }
    $hasLicence = $licHere.Installed
    if ($licHere.Refused) { Write-UpdLog ('licence: the installed licence does not count here -- {0}. This installation is recorded as Community and not connected to Invardia: it takes its updates from the Community route, claims no install key and does not use a stored one for the update' -f $licHere.Why) }
    $routePick = Resolve-SIUpdaterUpdateRoute -HasLicence $hasLicence -Edition $edition -Source $(if (Get-Command -Name Get-SIUpdaterSettingText -ErrorAction SilentlyContinue) { Get-SIUpdaterSettingText -Name 'SI_Updater_Source' } else { '' }) -LicenceNotKnown:([bool]$licHere.NotKnown) -Channel ([string]$state.channel)
    if ($licHere.NotKnown) { Write-UpdLog ('WARNING: whether a licence is installed could not be read ({0}){1}' -f $licHere.Why, $(if ($routePick.Route -eq 'community') { ' -- ' + $script:SILicenceNotKnownText + '; no install key is sent' } else { ' -- the next run asks again' })) }
    $route = $routePick.Route
    if (-not $route) {
        # 3.1.122: not known which route is this install's. Nothing is asked, claimed or changed, and the update state is not saved
        # (the vault that did not answer holds it: what was read of it may be nothing)
        if ($imgCheck) { & $icIdle ("update source: {0}" -f $routePick.Reason); return 0 }
        Write-UpdLog ("WARNING: update source: {0}" -f $routePick.Reason); & $fail 'manifest' ([string]$routePick.Reason); Save-SIUpdaterTried -Store $Store -Reason ([string]$routePick.Reason) -NowUtc $now; return 1
    }
    Write-UpdLog ("update source: {0}" -f $routePick.Reason)
    # framework PRO-COMMUNITY-SAME (opt-in, owner 2026-11-11): the install route (a licence, or Pro waiting for its licence) is a
    # connected install, as before; an install on the Community route claims nothing and sends nothing that identifies it until
    # it said yes to "Connect this install to Invardia" (SI_Invardia_Connect, Test-SIInvardiaConnect). The Community manifest is
    # read anonymously (the ring only) either way.
    $connected = Test-SIUpdaterInvardiaConnected -Route $route
    $global:SI_UpdaterConnected = $connected
    if ($route -eq 'community') {
        # COMPAT: an existing Community install kept what it applied in cfg.InstallState 'CommunityUpdateState' -- carried over once
        $oldRow = if ($s['ReadCommunityState']) { [string](& $s.ReadCommunityState) } else { Read-SIUpdaterCommunityStateRow -Store $Store }
        if (Merge-SIUpdaterCommunityState -State $state -Json $oldRow) { Write-UpdLog ("update state: the earlier Community record is carried over (applied sequence {0}, {1})" -f $state.code.appliedSequence, $state.code.appliedVersion) }
    }
    # sequences are counted per manifest address: an install that moves between them (a Community install that gets a licence,
    # the same install changing edition) starts the new address from the version rule, never from the other address's sequence
    if ("$($state.channel)".Trim() -and "$($state.channel)" -ne $route) {
        Write-UpdLog ("update state: the manifest address moved from {0} to {1} -- the applied sequence starts again from the version this install runs" -f $state.channel, $route)
        $state.code.appliedSequence = [long]-1; $state.code.appliedWave = ''
        $state.code.ringSequences = ''; $state.code.highestSequence = [long]-1   # #1726: counted per address as well
    }
    $state.channel = $route
    $state.source = $route; if (-not $imgCheck) { $state.lastCheckUtc = $now; $state.lastError = ''; $state.code['unfinished'] = '' }
    # The from-version: what this updater recorded when it last applied a release (state.code.appliedVersion) when the
    # jobs' image tags know only its base version (images are tagged by content: v3.0.0-<hash>) -- never anything else
    $Deployed = Resolve-SIUpdaterRunningRelease -Deployed $Deployed -AppliedVersion ([string]$state.code.appliedVersion)
    # what this install runs, for the reports this run sends (the updater's own image release rides as its build)
    $global:SI_UpdaterEngineVersion = "$Deployed".Trim()
    $rc = 0
    # #1735: beside the step that did not finish, whether this run got to the check that only the new version answers
    $unchecked = { if ($global:SI_UpdaterRevisionsChecked) { '' } else { '+unchecked' } }
    # the installed release still waits for its templates (3c): every end of this run keeps saying so, also one that did nothing else
    $owedText = {
        $o = "$($state.templates.owedVersion)".Trim()
        if (-not $o -or ((Get-SIInvardiaCodeOf "$Deployed") -and (Compare-SIInvardiaVersion (Get-SIInvardiaCodeOf $o) (Get-SIInvardiaCodeOf "$Deployed")) -ne 0)) { return '' }   # (an image patch is the same release)
        'templates: {0} is installed, but its templates could not be written yet. {1}' -f $o, $(if ($SecurityOnly) { 'Updates are switched off here: the templates are tried again when Invardia offers {0} again, come with the next security release, or come when you switch updates on.' -f $o } else { 'They are tried again, or come with the next release.' })
    }
    $save = {
        if (-not $imgCheck -and -not "$($state.lastError)".Trim()) { $state.lastError = [string](& $owedText) }
        if ($null -ne $global:SI_UpdaterBuildUnread) { $state.buildUnreadRuns = [int]$global:SI_UpdaterBuildUnread; $state.buildUnreadUtc = $global:SI_UpdaterBuildUnreadUtc }   # (the run gate's count, 3.1.121)
        try { & $s.WriteSecret 'SI-Update-State' (ConvertTo-SIInvardiaUpdateStateJson -State $state) } catch { Write-UpdLog ("WARNING: the update state could not be saved in the Key Vault: {0}" -f $_.Exception.Message) }
        if ($Store) { try { Save-SIUpdaterInvardiaStateRow -Store $Store -Json (ConvertTo-SIInvardiaUpdateStateJson -State $state -Compact) } catch { Write-UpdLog ("WARNING: the update state could not be shown in the Pro database: {0}" -f $_.Exception.Message) } }
        # (the install's ring is never taken from a manifest: it is Invardia's record, written below by Save-SIUpdaterInstallRing)
    }

    # UPDATE-1.7: the ring this environment pulls for -- SI decides it; none = no pull (Request-SIInvardiaManifest says why)
    $ringArgs = @{ Store = $Store; ResourceGroup = $ResourceGroup; Channel = $route; DefaultRing = $(if ($route -eq 'community') { 3 } else { -1 }) }
    # (a licence that could not be read this time says nothing about the edition: Invardia's ring stays recorded)
    $ringArgs.OverRecord = [bool]($route -eq 'community' -and -not ($licHere -and $licHere.NotKnown))
    if ($s['InstallRing']) { $ringArgs['RecordedRing'] = & $s.InstallRing }   # (tests: the recorded ring without a database)
    $ringPick = Resolve-SIUpdaterInvardiaRing @ringArgs
    Write-UpdLog ("update ring: {0}" -f $ringPick.Reason)
    # the ring the updater's own status reports to Invardia carry (Send-SIUpdaterFailureReports -> Get-SITelemetryContext)
    $global:SI_UpdaterResolvedRing = $ringPick.Ring

    # ---- THE RUN GATE (owner 2026-10-23, SI-UpdaterRunGate.ps1): nothing that changes the install -- the database step,
    # the code roll, the size step, the template publish -- runs while a pipeline run is going. Asked once, at the first of
    # them; GO holds the install's lock to the end of this run. WAIT / UNREADABLE: nothing is changed, said plainly, and the
    # wait is handed to the pipeline runner (tag si-update-waits), which starts this updater again once the run has ended
    # and before it starts the next one. Seams (tests): RunGate { param($Holder) }, Beat, ExitGate, ReadWaits, WriteWaits,
    # SecondPass. A test that brings no seam never reaches Azure or a database (Go, nothing read or written).
    $real = -not (Get-Module -Name Pester)
    $gate = @{ Result = $null; Deferred = $false; CodeDeferred = $false; KeepWhy = ''; TagRead = $false; Tag = $null; JobId = ''; Cleared = $false; SecondPass = $false }
    $updaterJob = & $nameOf 'updater'
    $holder = if (Get-Command -Name Get-SIUpdaterRunGateHolder -ErrorAction SilentlyContinue) { Get-SIUpdaterRunGateHolder -Env $Env } else { 'caj-si-updater' }
    # KeepWhy: this run did not get through to its install step for a reason that may pass (Invardia did not answer, the download, the
    # check of the package). An update that waits then goes on waiting: its mark stays exactly as it is -- since when it waits
    # AND when it was last written (a new time there would let the runner start the updater again at every wake-up, and no run)
    $readTag = {
        if ($gate.TagRead) { return }
        $gate.TagRead = $true
        try {
            $t = if ($s['ReadWaits']) { & $s.ReadWaits } elseif ($real -and (Get-Command -Name Read-SIUpdaterWaitsTag -ErrorAction SilentlyContinue)) { Read-SIUpdaterWaitsTag -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -JobName $updaterJob } else { $null }
            if ($t) { $gate.Tag = ConvertFrom-SIUpdateWaitsTag -Value ([string]$t.Value); $gate.JobId = [string]$t.JobId }
        } catch { Write-UpdLog ("the update's wait mark could not be read: {0}" -f $_.Exception.Message) }
    }
    $writeTag = { param($value)
        if ($s['WriteWaits']) { $null = & $s.WriteWaits $value }
        elseif ($real -and $gate.JobId) { $null = Write-SIUpdaterWaitsTag -JobId $gate.JobId -Value $value }
        elseif ($real) { Write-UpdLog ("WARNING: the update's wait could not be handed to the pipeline runner: the updater job {0} could not be read -- the next update tries again" -f $updaterJob) } }
    # #1150: an "update now" start (SI_UPDATER_MODE update-now: the heartbeat's signal, Stop-SIRunAndUpdate, a person) also
    # respects a run that is only STARTING -- the pipeline runner's execution of the last minutes, not yet in the run record
    $startingRun = $null
    if ((& $get 'SI_UPDATER_MODE') -ieq 'update-now' -and (Get-Command -Name Get-SIUpdaterStartingRun -ErrorAction SilentlyContinue)) {
        $startingRun = { Get-SIUpdaterStartingRun -Executions @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider 'Microsoft.App/jobs/caj-si-flow/executions') -List) -NowUtc ([datetime]::UtcNow) }
    }
    $askGate = {
        if ($s['RunGate']) { & $s.RunGate $holder }
        elseif ($real -and (Get-Command -Name Invoke-SIUpdaterRunGate -ErrorAction SilentlyContinue)) {
            # 3.1.66 (review A delta): a WAIT only for the data sync's idle pass is confirmed from Azure (its executions): a pass
            # stopped or killed without saying its end never holds the update (an "update now" included)
            Invoke-SIUpdaterRunGate -Store $Store -Holder $holder -SubscriptionId $SubscriptionId -StartingRun $startingRun `
                -IdlePassAlive { Test-SIUpdaterIdlePassRunning -Executions @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider 'Microsoft.App/jobs/caj-si-asset-datasync/executions') -List) } `
                -BusyJobs { $en = Get-SIUpdaterEnvironment -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -UpdaterJob $updaterJob
                            @(Get-SIUpdaterBusyJobs -JobNames @($en.JobNames) -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) } `
                -DatabaseMissing { if ($Store -and "$($Store.Server)" -and "$($Store.Database)") { Test-SIUpdaterDatabaseMissing -Server ([string]$Store.Server) -Database ([string]$Store.Database) -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } else { $false } }
        } else { [pscustomobject]@{ Go = $true; Verdict = 'Go'; Kind = ''; Reason = 'no run gate in this image'; RunId = ''; LockTaken = $false; Holder = '' } }
    }
    $passGate = {
        if ($gate.Result) { return $gate.Result }
        $r = & $askGate
        Write-UpdLog ("run gate: {0}" -f $r.Reason)
        # ROLL-HUNG-1 (framework 2026-11-20): a WAIT for a run whose step is HUNG (10x its usual length, at least 120 min, no
        # log line since its start) stops that one execution, reports the pipeline as stuck and asks the gate again. A run
        # that writes log lines is never stopped. Seam (tests): HungCheck { param($RunId) } -> @{ Stopped = @() }.
        if (-not $r.Go -and [string]$r.Verdict -eq 'Wait' -and "$($r.RunId)".Trim()) {
            # #1493: a hung check that cannot be done leaves the WAIT as it is -- never a failed update
            try {
                $hung = $null
                if ($s['HungCheck']) { $hung = & $s.HungCheck ([string]$r.RunId) }
                elseif ($real -and (Get-Command -Name Invoke-SIUpdaterHungStepGate -ErrorAction SilentlyContinue)) { $hung = Invoke-SIUpdaterHungStepGate -Store $Store -RunId ([string]$r.RunId) -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId }
                if ($hung -and @($hung.Stopped).Count) {
                    $r = & $askGate
                    Write-UpdLog ("run gate (after the hung step was stopped): {0}" -f $r.Reason)
                }
            } catch { Write-UpdLog ("whether a step of the run is hung could not be read ({0}) -- the update waits, as before" -f (Hide-SIInvardiaSecret $_.Exception.Message)) }
        }
        # AN UPDATE NEVER CANCELS A RUNNING PIPELINE (owner 2026-11-05: "it must not auto cancel a running job due to missing
        # upd"; it replaces the 6-hour bound of 2026-10-29, which cut a run after its Risk Analysis had finished). The update
        # waits for the run to end and is installed between two runs (the wait mark: a run that ends starts no new one first).
        $gate.Result = $r
        # #911 (d): the lock is beaten at EVERY step of the update from here on -- also inside the release's own update script
        # (setup\Invoke-SIContainerUpdate.ps1 beats it at each of its steps through Invoke-SIUpdaterLockBeat)
        if ($r.LockTaken -and (Get-Command -Name Register-SIUpdaterLockBeat -ErrorAction SilentlyContinue)) {
            Register-SIUpdaterLockBeat -Store $Store -Holder $holder -Beat $(if ($s['Beat']) { $s['Beat'] } else { $null }) -Real:([bool]$real)
        }
        if ($r.Go) {
            # the wait is over: the mark is taken away, so the pipeline runner holds nothing for it
            # (KeepWhy: the size step passed the gate, the update itself was not reached -- it still waits)
            if (-not $gate.KeepWhy) {
                & $readTag
                if ($gate.Tag) { & $writeTag ''; $gate.Cleared = $true; Write-UpdLog ("the update waited since {0:yyyy-MM-dd HH:mm}Z -- it is installed now, between two pipeline runs" -f $gate.Tag.SinceUtc) }
                $state.waitsSinceUtc = $null; $state.waitsReason = ''; $state.waitsKind = ''
            }
        }
        $r
    }
    $markWaits = {
        param($r)
        if ($gate.Deferred) { return }
        # #1493: DEFERRING NEVER FAILS -- the update waits for the run whatever happens while its wait is recorded; a mark or
        # a stage that cannot be written is one warning line (the next update writes it again), never a failed update
        $gate.Deferred = $true
        # a forced update: the order waits too, also when what held the install lets go of it before the order looks again
        if ($global:SI_UpdaterForce) { $global:SI_UpdaterForce.Waits = [pscustomobject]@{ RunId = [string]$r.RunId; Reason = [string]$r.Reason } }
        try {
            & $readTag
            $since = $now
            if ($gate.Tag -and $gate.Tag.SinceUtc) { $since = [datetime]$gate.Tag.SinceUtc }
            elseif ($state.waitsSinceUtc) { try { $since = [datetime]$state.waitsSinceUtc } catch { $since = $now } }
            $state.waitsSinceUtc = $since; $state.waitsReason = [string]$r.Reason; $state.waitsKind = [string]$r.Kind
            & $writeTag (ConvertTo-SIUpdateWaitsTag -SinceUtc $since -SetUtc $now -Kind $(if ($r.Kind -in @('run', 'store')) { [string]$r.Kind } else { 'run' }) -Reason ([string]$r.Reason))
        } catch { Write-UpdLog ("WARNING: the update's wait could not be recorded in full ({0}) -- the update still waits for the run; the next update records it again" -f (Hide-SIInvardiaSecret $_.Exception.Message)) }
        try { & $track 'waiting' ([string]$r.Reason) } catch { Write-UpdLog ("WARNING: the update's waiting stage could not be reported ({0}) -- the update still waits for the run" -f (Hide-SIInvardiaSecret $_.Exception.Message)) }
    }
    # #1493 THE PEEK: before the release is downloaded -- a pipeline run that is going defers the update at once (read only;
    # the install's lock is taken later, by the run gate, before the database step). Seam (tests): RunGatePeek { param($Holder) }.
    # A test that brings no seam never reaches a database (Go: the run gate decides).
    $peekGate = {
        $p = if ($s['RunGatePeek']) { & $s.RunGatePeek $holder }
             elseif ($real -and (Get-Command -Name Invoke-SIUpdaterRunGatePeek -ErrorAction SilentlyContinue)) {
                 Invoke-SIUpdaterRunGatePeek -Store $Store -Holder $holder `
                     -DatabaseMissing { if ($Store -and "$($Store.Server)" -and "$($Store.Database)") { Test-SIUpdaterDatabaseMissing -Server ([string]$Store.Server) -Database ([string]$Store.Database) -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup } else { $false } }
             } else { $null }
        if (-not $p) { return [pscustomobject]@{ Go = $true; Verdict = 'Go'; Kind = ''; Reason = ''; RunId = ''; LockTaken = $false; Holder = $holder } }
        Write-UpdLog ("run gate (before the download): {0}" -f $p.Reason)
        # ROLL-HUNG-1, as at the run gate: a WAIT for a run whose step is HUNG stops that one execution and looks again
        if (-not $p.Go -and [string]$p.Verdict -eq 'Wait' -and "$($p.RunId)".Trim()) {
            try {
                $hung = $null
                if ($s['HungCheck']) { $hung = & $s.HungCheck ([string]$p.RunId) }
                elseif ($real -and (Get-Command -Name Invoke-SIUpdaterHungStepGate -ErrorAction SilentlyContinue)) { $hung = Invoke-SIUpdaterHungStepGate -Store $Store -RunId ([string]$p.RunId) -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId }
                if ($hung -and @($hung.Stopped).Count) {
                    $p2 = if ($s['RunGatePeek']) { & $s.RunGatePeek $holder } else { Invoke-SIUpdaterRunGatePeek -Store $Store -Holder $holder }
                    if ($p2) { $p = $p2; Write-UpdLog ("run gate (before the download, after the hung step was stopped): {0}" -f $p.Reason) }
                }
            } catch { Write-UpdLog ("whether a step of the run is hung could not be read ({0}) -- the update waits, as before" -f (Hide-SIInvardiaSecret $_.Exception.Message)) }
        }
        $p
    }
    $beat = { param($what) if ($gate.Result -and $gate.Result.LockTaken) { if ($s['Beat']) { $null = & $s.Beat $holder $what } elseif ($real) { $null = Update-SIUpdaterRunGateBeat -Store $Store -Holder $holder -What ('an update of SecurityInsight: ' + $what) } } }
    # the template publish waits too (a gate already passed this run is not asked again)
    $templatesGo = { $g = & $passGate; if (-not $g.Go) { Write-UpdLog ("templates: not installed now -- {0}" -f $g.Reason); & $markWaits $g; return $false }; & $beat 'the template pack'; $true }

    try {
    try {
        # ---- 1. the install key: stored, or claimed (never in a loop after a 409) ----
        # 'claim it again' (one-shot): the request is taken away BEFORE the claim, so it is used once whatever the answer
        $global:SI_UpdaterStep = 'claim'
        $again = if ($imgCheck -or $SecurityOnly) { [pscustomobject]@{ Asked = $false; Reason = ''; By = '' } } else { Receive-SIUpdaterClaimAgain -Store $Store }
        if ($again.Reason) { Write-UpdLog ("install key, claim again: {0}" -f $again.Reason) }
        $force = [bool]($again.Asked -and $state.claimResult -eq 'conflict')
        if ($again.Asked -and -not $force) { Write-UpdLog ("install key, claim again: the claim is not held (last claim: {0}) -- nothing to claim again" -f $(if ($state.claimResult) { $state.claimResult } else { 'none' })) }
        # 3.1.123: did this installation ever have a key (Get-SIInvardiaKeyExistsText)? Asked only when a claim is answered "a key exists"
        if (-not $s['HadKey'] -and $Store -and $Store.Invoke) {
            $s['HadKey'] = {
                $rows = @(& $Store.Invoke "SET NOCOUNT ON; IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'InvardiaEnvironment';" ([ordered]@{}) 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                [bool]@($rows | Where-Object { "$(if ($_ -is [System.Collections.IDictionary]) { $_['Value'] } elseif ($_.PSObject.Properties['Value']) { $_.Value })".Trim() }).Count
            }
        }
        $icUnread = ''   # why the stored install key could not be read ('' = it was read): never the same as "none is stored"
        $claim = if ($imgCheck -or $SecurityOnly) { $icKey = ''; try { $icKey = "$(& $s.ReadSecret $script:SIInvardiaUpdateSecretKey)".Trim() } catch { $icKey = ''; $icUnread = "$($_.Exception.Message)" }; [pscustomobject]@{ Action = $(if ($icKey -or $imgCheck) { 'present' } else { 'off' }); Reason = $(if ($imgCheck) { 'the image check reads the stored install key only (it never claims one)' } elseif ($icKey -or $route -eq 'community') { 'updates are switched off: the stored install key is read only, never claimed' } elseif ($icUnread) { 'updates are switched off, and the stored install key could not be read ({0}) -- the next check reads it again' -f (Hide-SIInvardiaSecret $icUnread) } else { 'updates are switched off and NO install key is stored: none is claimed, so a security release cannot be checked here until updates are switched on once' }); HasKey = [bool]$icKey } }
                  elseif ($licHere.NotKnown -and $route -eq 'community') { [pscustomobject]@{ Action = 'off'; Reason = ('no claim and no key this run: ' + $script:SILicenceNotKnownText); HasKey = $false } }
                  elseif ($connected) { Request-SIInvardiaInstallKey -State $state -Seams $s -BaseUrl $base -NowUtc $now -Force:$force -Community:($route -eq 'community') }
                  else { [pscustomobject]@{ Action = 'off'; Reason = (Get-SIInvardiaConnectSkipText -What 'no install key claim'); HasKey = $false } }
        if ($force) {
            $state.claimAgainResult = [string]$claim.Action; $state.claimAgainBy = [string]$again.By; $state.claimAgainUtc = $now
            Write-UpdLog ("install key, claim again: claimed once -- {0}" -f $(if ($claim.Action -eq 'claimed') { 'claimed' } elseif ($claim.Action -eq 'conflict') { 'Invardia refused it again (409); held until the next request' } else { $claim.Action }))
        }
        Write-UpdLog ("install key: {0} -- {1}" -f $claim.Action, $claim.Reason)
        if (Get-Command -Name Get-SIUpdaterClaimFailure -ErrorAction SilentlyContinue) { $cf0 = Get-SIUpdaterClaimFailure -Claim $claim; if ($cf0) { & $fail 'claim' $cf0 } }
        if ($route -eq 'invardia' -and -not $claim.HasKey -and (Get-Command -Name Get-SIAssignedLicence -ErrorAction SilentlyContinue) -and $s['ReadSecret']) {
            # framework INSTALL-1: no licence yet -- the existing licence request (knock, owner approval, pull) brings it; said in plain words
            $al = Get-SIAssignedLicence -ReadSecret $s['ReadSecret']
            if (-not $al.Assigned) { Write-UpdLog ('{0} ({1})' -f $script:SIAwaitLicenceText, $al.Reason) }
        }
        # the install route needs the key; the Community route is anonymous and goes on without one (the same steps follow)
        if (-not $claim.HasKey -and $route -ne 'community') { if ($imgCheck) { & $icIdle 'image check: this install has no Invardia install key yet -- the nightly update claims it; nothing checked'; return 0 }; if ($SecurityOnly -and $icUnread) { return 0 }; if ($SecurityOnly) { $state.lastError = 'security releases cannot be checked: updates are switched off and no install key is stored' }; & $save; return 0 }
        # framework INSTALL-1: the licence is assigned and the key claimed -- the jobs the install parked go on now (only those
        # marked si-awaits-licence; a job an administrator disabled stays disabled). Never fails the run: the next run tries again.
        if (-not $imgCheck -and -not $SecurityOnly -and $claim.HasKey -and (Get-Command -Name Resume-SIAwaitingLicenceJobs -ErrorAction SilentlyContinue)) {
            try {
                $parkedNow = if ($s['ListJobs']) { @(& $s.ListJobs) } elseif ($real) { @(Get-SIUpdaterJobs -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) } else { @() }
                $patchJob = if ($s['PatchJob']) { $s['PatchJob'] } else { { param($j, $b) $null = Invoke-SIUpdaterArm -Method PATCH -Path ([string]$j.id) -Body $b; $true } }
                $on = @(Resume-SIAwaitingLicenceJobs -Jobs $parkedNow -Patch $patchJob -Log { param($m) Write-UpdLog $m })
                if ($on.Count) { Write-UpdLog ('the licence is assigned: {0} job(s) are switched on -- {1}' -f $on.Count, ($on -join ', ')) }
            } catch { Write-UpdLog ('the jobs waiting for the licence were not switched on now ({0}) -- the next run tries again' -f $_.Exception.Message) }
        }
        $global:SI_UpdaterStep = 'manifest'
        $ep = Get-SIInvardiaUpdatesEndpoint -State $state -BaseUrl $base
        # DATA-SI3-B011: an Admin's acceptance of a manual step is a ROW (cfg.ConfigApproval, Kind update-manual-step, with who
        # approved), taken once here -- never the job's environment. Not on the image check / a security-only run.
        $msa = if ($imgCheck -or $SecurityOnly) { [pscustomobject]@{ Accept = (ConvertFrom-SIUpdaterManualStepAccept ''); Reason = '' } }
           elseif ($s['ManualStepAccept']) { [pscustomobject]@{ Accept = (ConvertFrom-SIUpdaterManualStepPayload -Payloads @(& $s.ManualStepAccept)); Reason = 'accepted on the Settings page (test seam)' } }   # (tests: the taken rows' payloads)
           else { Receive-SIUpdaterManualStepAccept -Store $Store }
        if ($msa.Reason) { Write-UpdLog ("manual step: {0}" -f $msa.Reason) }
        $accept = $msa.Accept
        # Invardia S16: the install's LASTING id (SI-InstallId, made once by the licence knock), read once for both pulls and
        # sent as X-Invardia-Install-Id -- read only; none / unreadable = no header, never a made-up one
        # live 2026-11-01: an install whose licence was renewed before 3.0.17 never knocked again, and the heartbeat's identity
        # may not write the vault -- so no install had an id. The updater holds Key Vault Secrets Officer (it writes
        # SI-Update-State): it CREATES the id once when missing (Resolve: create once, never rewrite, the oldest version wins)
        $installId = if ((Get-Command -Name Resolve-SIInvardiaInstallId -ErrorAction SilentlyContinue) -and $s['ReadSecret'] -and $s['WriteSecret']) { Resolve-SIInvardiaInstallId -ReadSecret $s['ReadSecret'] -WriteSecret $s['WriteSecret'] -ReadVersions $s['ReadVersions'] }
                      elseif ((Get-Command -Name Get-SIInvardiaInstallId -ErrorAction SilentlyContinue) -and $s['ReadSecret']) { Get-SIInvardiaInstallId -ReadSecret $s['ReadSecret'] -ReadVersions $s['ReadVersions'] } else { '' }
        Write-UpdLog ("install id: {0}" -f $(if ($installId) { 'present (sent to Invardia with the update check)' } else { 'none -- the vault could not be read or written; sent without it this time' }))
        # ---- RING-AUTHORITY-1: on the install route the ring is Invardia's record (POST /head WITHOUT a ring), or the last one it
        # gave when it does not answer; never the own ring. Refused / none on record / malformed / 429: nothing ring-dependent this run. The head is
        # asked with the real HTTP client, or a test's HeadHttp seam -- a test that stubs only the manifest (Http) is not asked. ----
        $ringStop = $null
        # #1722 (framework UPDATE-1.6 (g)): updates switched off -- every update call says so (featureUpdatesOff: true) with the version
        # this install runs. Not readable = no call at all: said in one line, nothing installed (never a call without the field)
        $offRunning = if ($SecurityOnly) { ConvertTo-SIInvardiaRunningVersion "$Deployed" } else { '' }
        if ($SecurityOnly -and -not $offRunning -and $Blocked -notcontains 'engine-image') {   # (a customer's block is said below, as ever)
            $line = 'updates are switched off on this install and the version it runs could not be read{0} -- Invardia is not asked for a security release, and nothing is installed; the next run reads it again' -f $(if ("$Deployed".Trim()) { " ('$("$Deployed".Trim())')" } else { '' })
            if ($imgCheck) { & $icIdle ('image check: ' + $line); return 0 }
            Write-UpdLog $line
            $state.code.lastAction = 'off'; $state.code.lastReason = $line; $state.lastError = "code: $line"; & $save
            return 0
        }
        $headNothing = $false
        # the anonymous Community route never asks Invardia's record: no source is reported ('' -- as PIM records for a run
        # that never asked; Update.ringSource is then left out of the heartbeat)
        $global:SI_UpdaterRingSource = ''
        if ($route -ne 'community') {
            $headSeams = $s
            if (-not $s['HeadHttp'] -and $s['Http']) { $headSeams = $null }
            if ($headSeams) {
                # every scheduled check asks /head (UPDATE-RETRY-AFTER-1: no stored wait may skip or delay the nightly run, the
                # wake-up after a pipeline run or an Update now)
                $offArg = @{}; if ($SecurityOnly) { $offArg = @{ FeatureUpdatesOff = $true; RunningVersion = $offRunning } }
                $ra = Resolve-SIInvardiaRingAuthority -Seams $headSeams -HeadUri (Get-SIInvardiaHeadUri -ManifestUri $ep.ManifestUri) -KeyHeader $ep.KeyHeader -InstallId $installId -OwnRing $ringPick.Ring -LastRing (Get-SIUpdaterLastInvardiaRing -Store $Store -State $state) @offArg
                Write-UpdLog $ra.Line
                if ($ra.NoRecord) {
                    # Invardia has none on record: the ring it gave before is no longer its ring, so no other part asks with it either.
                    # The 15-minute check saves nothing else: it writes this down once, and only over a state that was read
                    $wasRecord = ("$($state['ringSource'])" -ceq 'record')
                    $state['ringSource'] = ''
                    $null = Save-SIUpdaterInstallRing -Store $Store -NoRecord
                    if ($imgCheck -and $wasRecord -and "$stateJson".Trim()) { & $save }
                }
                elseif ($ra.RingSource -eq 'record') { $null = Save-SIUpdaterInstallRing -Store $Store -Ring $ra.Ring -Channel $route }
                # #1722: updates off and Invardia's head names no version = no security release waits: no manifest is pulled
                if ($SecurityOnly -and $ra.PSObject.Properties['NothingToInstall'] -and $ra.NothingToInstall) { $headNothing = $true }
                if ($ra.Refused -or $ra.Malformed -or $ra.Busy) {
                    $ringStop = $ra
                    $ringPick = [pscustomobject]@{ Ring = $null; Source = ''; Reason = $ra.Line }
                    # a stopped check used no ring: the state and the reports keep the LAST run's source and ring (as PIM's
                    # Get-PimUpdaterRunRing) -- never '' written over them, never the own ring reported as the effective one
                    $global:SI_UpdaterRingSource = [string]$state['ringSource']
                    $global:SI_UpdaterResolvedRing = $null
                    try { if ($null -ne $state.code.lastRing -and "$($state.code.lastRing)".Trim() -match '^[0-3]$') { $global:SI_UpdaterResolvedRing = [int]"$($state.code.lastRing)".Trim() } } catch { $global:SI_UpdaterResolvedRing = $null }
                    # said ONCE in the run record, as the manifest step (the agreed FailedStep list); a 429 / 503 is a retry --
                    # never the update's error; the 15-minute image check says nothing (the nightly run reports it)
                    if (-not $ra.Busy -and -not $imgCheck -and -not ($ra.PSObject.Properties['NotAsked'] -and $ra.NotAsked)) { & $fail 'manifest' ([string]$ra.Line) }
                } else {
                    $ringPick = [pscustomobject]@{ Ring = $ra.Ring; Source = $(if ($ra.RingSource -eq 'record') { 'record' } else { $ringPick.Source }); Reason = $ra.Line }
                    $global:SI_UpdaterRingSource = [string]$ra.RingSource
                    $global:SI_UpdaterResolvedRing = $ringPick.Ring
                }
            } else { $global:SI_UpdaterRingSource = 'own' }
        }
        if (-not $ringStop) { $state['ringSource'] = [string]$global:SI_UpdaterRingSource }
        $ask = {
            param($kind)
            $k = $state[$kind]
            if ($ringStop) {
                # RING-AUTHORITY-1 4(c): no update, no install, no fallback to the own ring, no second call this run -- recorded in
                # the state like any check (a 429 / 503 = 'waiting', a retry -- no wait is stored, the next scheduled check asks; a
                # refusal / malformed / no ring on record = 'refused', the update's error; not asked, no key or licence yet = 'off')
                $rs = New-SIInvardiaManifestResult -Kind $kind -Action $(if ($ringStop.Busy) { 'waiting' } elseif ($ringStop.NotAsked) { 'off' } else { 'refused' }) -StatusCode 0 -Reason ([string]$ringStop.Line -replace '^update ring: ', '')
                Set-SIInvardiaUpdateCheck -State $state -Result $rs -NowUtc $now
                Write-UpdLog ("{0} manifest: not asked -- {1}" -f $kind, $rs.Reason)
                return $rs
            }
            # (round 2 of 3.1.83, UPDATE-RETRY-AFTER-1: no stored wait -- a nextTryUtc an older updater left is ignored and cleared;
            # every scheduled check asks)
            # #1726: the sequence this install applied is the one OF THE RING it asks for. Moved to another ring since the last
            # applied release: the manifest is verified without a sequence, and the ring-change rule below decides (both routes)
            $askRing = $ringPick.Ring
            $ringSeq = Get-SIInvardiaRingSequence -KindState $k -Ring $askRing
            $askSeq = if ($ringSeq.Other) { [long]-1 } else { [long]$k.appliedSequence }
            $r = if ($route -eq 'community') {
                     # the Community route (anonymous, per ring): the same signed-manifest checks, answered in the same shape
                     if ($null -eq $ringPick.Ring) { New-SIInvardiaManifestResult -Kind $kind -Action 'off' -Reason $ringPick.Reason }
                     else {
                         $cb = Get-SIUpdaterCommunityBase -Override $(if ($s['CommunityBaseUrl']) { $cbo = $s['CommunityBaseUrl']; if ($cbo -is [scriptblock]) { [string](& $cbo) } else { [string]$cbo } } else { '' })   # (tests only: Seams.CommunityBaseUrl)
                         if ($cb.Note) { Write-UpdLog $cb.Note }
                         Request-SIUpdaterCommunityCode -Ring ([int]$ringPick.Ring) -AppliedSequence $askSeq -RunningVersion "$Deployed" -AcceptManualStepSequence $accept[$kind] -BaseUrl $cb.Base -Seams $s -FeatureUpdatesOff:$SecurityOnly
                     }
                 } else {
                     Request-SIInvardiaManifest -Kind $kind -Seams $s -BaseUrl $base -AppliedSequence $askSeq -AcceptManualStepSequence $accept[$kind] -FeatureUpdatesOff:$SecurityOnly `
                         -ManifestUri $ep.ManifestUri -KeyHeader $ep.KeyHeader -RunningVersion $(if ($kind -eq 'code') { "$Deployed" } else { '' }) `
                         -Ring $ringPick.Ring `
                         -AppliedWave $(if ($k.Contains('appliedWave')) { [string]$k.appliedWave } else { '' }) -AppliedVersion ([string]$k.appliedVersion) -InstallId $installId
                 }
            if (($ringSeq.Other -or $ringSeq.Highest -gt [long]$k.appliedSequence) -and $r -and $r.Action -in 'update', 'hold' -and $r.Manifest) {
                $mark = [bool](Test-SIUpdaterSignedRollbackMark -Manifest $r.Manifest)
                $rv = Get-SIInvardiaOtherRingVerdict -Version ([string]$r.Version) -Sequence ([long]$r.Sequence) -Rollback $mark -RingSequence $ringSeq `
                          -RunningVersion $(if ($kind -eq 'code') { "$Deployed" } else { '' }) -AppliedVersion ([string]$k.appliedVersion) -Ring $(if ("$askRing" -match '^[0-3]$') { [int]"$askRing" } else { -1 })
                if ($rv.Action) { $r.Action = $rv.Action; $r.Reason = $rv.Reason; $r.Ok = ($rv.Action -eq 'current') }
                # an old rollback that was refused is never silent (Invardia 2026-12-19): on the run report of every update run, as any refused older version (the 15-minute check only logs it)
                if ($rv.Action -eq 'refused' -and $mark -and -not $imgCheck -and (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue)) { Add-SIUpdaterFailure -Step 'manifest' -Text ([string]$rv.Reason) -Code 'si-upd-0809' }
            }
            Set-SIInvardiaUpdateCheck -State $state -Result $r -NowUtc $now
            # a 204 (nothing released for the ring) carries no manifest: the ring asked for is still the ring this install is on
            if ($r -and "$($r.Action)" -eq 'none' -and $null -ne $ringPick.Ring) { try { $k.lastRing = [int]$ringPick.Ring } catch { } }
            Write-UpdLog ("{0} manifest: {1} -- {2}" -f $kind, $r.Action, $r.Reason)
            # CR3 (#657): a manifest Invardia served for a pre-release wave -- said once in the log
            if ($r.PSObject.Properties['Wave'] -and "$($r.Wave)".Trim()) { Write-UpdLog ("{0}: Invardia serves {1} to this install early, in the pre-release wave '{2}' (no ring move; the header shows it)" -f $kind, $r.Version, $r.Wave) }
            $r
        }

        # ---- 2. templates: is a pack released for this ring at all? (the template channel is a licensed feature: asked on
        # the install route only; a Community install takes the release's own templates through the template gate) ----
        $tpl = $null; $channel = $false
        if ($Store -and $route -ne 'community' -and -not $imgCheck -and -not $SecurityOnly) { $tpl = & $ask 'templates'; $channel = [bool]($tpl -and $tpl.Action -in @('update', 'current', 'hold')) }

        # the release package of a verified code result, by the route's package source: @{ Ok; Reason; Root; Commit; Version }
        # (the install route: the Pro package, size + SHA-256, its shape and VERSION; the Community route: the public zip)
        $fetchCode = {
            param($res, $dir, [string]$Name = 'SecurityInsight', [switch]$Quiet)
            if ($route -eq 'community') { return (Save-SIUpdaterCommunityRelease -Result $res -Work $dir -Seams $s -Ring $(if ($null -ne $ringPick.Ring) { [int]$ringPick.Ring } else { 0 })) }
            $ff = Save-SIInvardiaUpdateFile -Result $res -OutDir $dir -Seams $s
            if (-not $ff.Ok) { return [pscustomobject]@{ Ok = $false; Step = 'download'; Reason = $ff.Reason; Root = ''; Commit = ''; Version = '' } }
            if (-not $Quiet) { Write-UpdLog ("code: {0}" -f $ff.Reason) }
            $sh = Test-SIFeedArchiveShape -Path $ff.Path
            # the archive's VERSION is the signed version, or the VERSION of which it is a build (3.0.0.<build>, ring 1)
            if (-not $sh.Ok -or -not (Test-SIInvardiaReleaseOfVersion -Released $res.Version -Archive $sh.Version)) {
                $why = if (-not $sh.Ok) { "not a usable release: $($sh.Reason)" } else { "it holds SecurityInsight $($sh.Version), not the $($res.Version) the signed manifest names" }
                Remove-Item -LiteralPath $ff.Path -Force -ErrorAction SilentlyContinue   # nothing of a refused package stays
                return [pscustomobject]@{ Ok = $false; Step = 'verify'; Reason = $why; Root = ''; Commit = ''; Version = '' }
            }
            $root = Join-Path $dir $Name
            try { $nf = Expand-SIUpdaterSolution -ZipPath $ff.Path -Destination $root }
            catch {
                $why = "it could not be unpacked: $($_.Exception.Message)"
                Remove-Item -LiteralPath $ff.Path, $root -Recurse -Force -ErrorAction SilentlyContinue
                return [pscustomobject]@{ Ok = $false; Step = 'verify'; Reason = $why; Root = ''; Commit = ''; Version = '' }
            }
            if (-not $Quiet) { Write-UpdLog ("{0} file(s) of SecurityInsight {1} extracted" -f $nf, $res.Version) }
            [pscustomobject]@{ Ok = $true; Reason = ''; Root = $root; Commit = "$($sh.Commit)"; Version = "$($res.Version)" }
        }

        # ---- the templates of the release the jobs run, which could not be written when its code went in: only they are tried again (3c; with
        # updates switched off also where the run ends earlier). Dot-sourced: it sets this run's $rc and $siNow ----
        $retryOwed = {
            $owed = "$($state.templates.owedVersion)".Trim()
            if (-not $imgCheck -and $owed -and -not $roll -and $Store -and (Get-SIInvardiaCodeOf "$runs")) {   # (which release runs is not known: nothing is taken away)
                if ((Compare-SIInvardiaVersion (Get-SIInvardiaCodeOf $owed) (Get-SIInvardiaCodeOf "$runs")) -ne 0) { $state.templates.owedVersion = '' }   # another release runs now: its own update wrote its templates
                elseif (-not ($code -and $code.Action -in @('update', 'current') -and (Compare-SIInvardiaVersion $code.Version $runs) -eq 0)) {
                    Write-UpdLog ("configuration templates: those of {0} are still to be written, and Invardia does not offer that release now -- they come with the next release, or with the next run that is offered {0}" -f $owed)
                    if (-not "$($state.lastError)".Trim()) { $state.lastError = [string](& $owedText) }
                }
                elseif (& $templatesGo) {
                    try {
                        if (-not $siNow) {
                            $cf = & $fetchCode $code (Join-Path $Work 'installed') ('installed-' + $runs) -Quiet
                            if (-not $cf.Ok) { throw ('the release {0} could not be read ({1})' -f $runs, $cf.Reason) }
                            $siNow = [string]$cf.Root
                        }
                        $pubScript = Join-Path $siNow 'setup/Publish-SITemplates.ps1'
                        if ($ringPick.Ring -eq 1 -and (Test-Path -LiteralPath $pubScript) -and (Get-Command -Name $pubScript).Parameters.ContainsKey('InstallCurrent')) {
                            $pub = & $pubScript -InstallPath $siNow -Store $Store -InstallCurrent -PassThru | Where-Object { $_ -and $_.PSObject.Properties['Mode'] } | Select-Object -Last 1
                            if (-not $pub -or $pub.Mode -ne 'applied') { throw $(if ($pub) { [string]$pub.Reason } else { 'no result' }) }
                            $pt = [pscustomobject]@{ Done = $true; Fingerprint = ''; Reason = 'the templates of the installed release are written now' }
                        } else { $pt = Invoke-SIUpdaterPendingTemplates -SIRoot $siNow -Store $Store -AcceptFingerprint $AcceptFingerprint }
                        # published, or it waits for an Admin's yes from here on (step 3b): either way nothing is owed any more
                        if ("$($state.lastError)".Trim() -and "$($state.lastError)" -ceq [string](& $owedText)) { $state.lastError = '' }   # (a save of this run said it still waited)
                        $state.templates.owedVersion = ''
                        Write-UpdLog ("configuration templates of {0}: {1}" -f $runs, $(if ($pt.Done) { 'written' } else { $pt.Reason }))
                        if (-not $pt.Done) { $state.templates.hold = $pt.Reason; if ($pt.Fingerprint) { $state.templates.pendingFingerprint = $pt.Fingerprint } }
                    } catch {
                        $m = "$($_.Exception.Message)"
                        $state.lastError = ('templates: {0} is installed, but its templates could not be written: {1} -- the next update tries only the templates again' -f $runs, $m)
                        Write-UpdLog ("configuration templates FAILED: {0}" -f $m); & $fail 'templates' ("configuration templates FAILED: {0}" -f $m); $rc = 1
                    }
                }
            }
        }

        # ---- 3. code ----
        $code = $null; $siNow = $null; $runs = $Deployed; $dec = $null; $roll = $null; $relCommit = ''; $imageOnly = $false; $imageOnlyRan = $false
        if ($Blocked -contains 'engine-image') {
            Write-UpdLog 'code: the customer blocks engine-image updates -- not asked'
            # #1722: recorded as the hold it is -- the web app says that security releases are not installed here either, and the heartbeat
            # names the block (Update.hold). The short text is turned into the page's sentence (UpdateStateReader.cs); cleared by the next check
            $state.code.hold = 'BLOCK: engine-image (SI_UPDATER_BLOCK)'; if (-not "$($state.code.lastAction)".Trim()) { $state.code.lastAction = 'off' }   # (an earlier run's own result stays)
            if ($SecurityOnly -and -not $imgCheck) { $state.waitsSinceUtc = $null; $state.waitsReason = ''; $state.waitsKind = ''; & $save }   # (nothing waits for a pipeline run here)
        }
        else {
            # #1677: the hold of the run before (cleared by the check below), for the count of version-unknown holds in a row
            $prevCodeHold = [string]$state.code.hold
            # (templates of the installed release are owed: the manifest is asked all the same -- it may name that release)
            if ($headNothing -and -not (& $owedText)) {
                # #1722: updates off and Invardia's head answered version null -- no security release waits; the manifest is not pulled
                $code = New-SIInvardiaManifestResult -Kind 'code' -Action 'none' -StatusCode 204 -Reason ('no security release from Invardia for this install (it runs {0}) -- nothing to install' -f $offRunning)
                Set-SIInvardiaUpdateCheck -State $state -Result $code -NowUtc $now
                Write-UpdLog ('code manifest: not pulled -- {0}' -f $code.Reason)
            } else { $code = & $ask 'code' }
            if ($code -and "$($code.Action)" -in @('network', 'waiting', 'error')) { $gate.KeepWhy = 'whether it is still the newest release could not be checked: {0}' -f "$($code.Reason)".Trim() }
        }
        # #1722 (framework UPDATE-1.6 (g)): updates are switched off -- the updater checks the SIGNED bytes itself: only a manifest with
        # lane "security", or a signed rollback while this install runs the version it took as a security release (or an image patch
        # of it), goes on (Test-SIUpdaterSecurityPass). A feature release stops here: nothing downloaded. What goes on meets every
        # hold, the run gate and the rollback rules as ever
        $secPass = if ($SecurityOnly -and $code) { Test-SIUpdaterSecurityPass -Result $code -Running "$Deployed" -SecurityVersion ([string]$state.code.securityVersion) } else { $null }
        if ($SecurityOnly -and (-not $secPass -or -not $secPass.Pass -or $code.Action -notin @('update', 'current', 'hold'))) {
            $read = [bool]($code -and "$($code.Action)" -in @('update', 'current', 'hold', 'none'))
            $line = 'updates are switched off on this install -- {0}' -f $(
                if (-not $code) { 'Invardia was not asked' }
                elseif (-not $read) { 'whether a security release waits could NOT be checked: {0}' -f "$($code.Reason)".Trim() }
                elseif ("$($code.Action)" -in @('update', 'hold') -and "$($code.Version)".Trim()) { '{0} -- it is not installed (only a security release from Invardia is)' -f $secPass.Why }
                else { 'no security release from Invardia waits for it (it runs {0}); nothing to install' -f $offRunning })
            if ($imgCheck) { & $icIdle ('image check: ' + $line); return 0 }
            Write-UpdLog $line
            if ($read) {
                # the state says so: a hold of a feature release, or a block that was taken away, is none any more while updates are off
                $state.code.hold = ''; $state.code.lastAction = 'off'; $state.code.lastReason = $line
                # (nor does anything wait for a pipeline run: an earlier deferral is over)
                $state.waitsSinceUtc = $null; $state.waitsReason = ''; $state.waitsKind = ''; . $retryOwed; & $save
            } elseif ($code -and "$($code.Action)" -in @('refused', 'error', 'unauthorized', 'forbidden', 'notfound', 'invalid', 'off')) {
                # a check that FAILED is a failure here too, and one this install's own setup stops ('off': no licence, key or ring) is said on
                # the page (a passing fault -- no answer, busy -- is asked again at the next check)
                $state.lastError = "code: $($code.Reason)"; if (-not $ringStop -and "$($code.Action)" -ne 'off') { & $fail 'manifest' ([string]$code.Reason) }; & $save
            }
            return $rc
        }
        if ($imgCheck -and -not $code) { & $icIdle (Get-SIImageCheckCandidate -Result $null).Line; return 0 }
        # framework UPDATE-NOW: a FORCED update installs the signal's version from this ring's signed manifest ONLY -- a
        # manifest that was not read, or that serves another version, installs nothing (said; the forced run reports it)
        if (-not $imgCheck -and $global:SI_UpdaterForce -and "$($global:SI_UpdaterForce.Version)".Trim()) {
            $fv = "$($global:SI_UpdaterForce.Version)".Trim()
            # (a check stopped before the manifest -- the ring not confirmed, Invardia busy -- returns a result WITHOUT a manifest:
            # the same as not read)
            $fNot = if ($ringStop) { ([string]$ringStop.Line -replace '^update ring: ', '').Trim() } elseif ($code -and "$($code.Reason)".Trim()) { "$($code.Reason)".Trim() } else { '' }
            $fWhy = if (-not $code -or -not $code.Manifest) { 'the ring''s signed manifest was not read this run{1}, so {0} was not installed' -f $fv, $(if ($fNot) { " ($fNot)" } else { '' }) }
                    elseif ((Compare-SIInvardiaVersion "$($code.Version)" $fv) -ne 0) { 'the ring''s signed manifest serves {0}, not the {1} the force names -- nothing was installed' -f $code.Version, $fv }
                    else { '' }
            if ($fWhy) { $global:SI_UpdaterForce.Refused = $fWhy; $global:SI_UpdaterForce.NotRead = [bool](-not $code -or -not $code.Manifest); Write-UpdLog ('code: forced update -- {0}' -f $fWhy); & $save; return 0 }
        }
        if ($code) {
            $dec = Get-SIUpdaterInvardiaCodeDecision -Result $code -Deployed $Deployed -AppliedSequence $state.code.appliedSequence -AppliedWave ([string]$state.code.appliedWave) -Recorded ([string]$global:SI_UpdaterRecordedVersion) -AppliedVersion ([string]$state.code.appliedVersion) `
                       -TagVersion ([string]$global:SI_UpdaterTagVersion) -RolledBackFrom ([string]$state.code.rolledBackFrom) `
                       -RingAppliedSequence (Get-SIInvardiaRingSequence -KindState $state.code -Ring $code.Ring).Sequence -UnfinishedVersion ([string]$state.code.resumeVersion)
            # #1677: a signed rollback's from-version goes into the state with the applied release (same save)
            $rbArg = @{}; if ($dec.PSObject.Properties['RolledBackFrom'] -and "$($dec.RolledBackFrom)".Trim()) { $rbArg['RolledBackFrom'] = [string]$dec.RolledBackFrom }
            if ($imgCheck) {
                # #1344: only an image-only release of what runs goes on -- a code release stays on the nightly update
                $cand = Get-SIImageCheckCandidate -Result $code -Decision $dec -Deployed "$Deployed" -Ring $ringPick.Ring
                if (-not $cand.Go -and $cand.Start) {
                    # #1722: a SECURITY code release -- the updater is started for it now; it installs between two pipeline runs, as ever
                    $null = Invoke-SIUpdaterSecurityStart -Result $code -Line $cand.Line -Store $Store -Env $Env -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -NowUtc $now -Seams $s
                    return 0
                }
                if (-not $cand.Go) { & $icIdle $cand.Line; return 0 }
                Stop-SIUpdaterQuiet -Flush
                Write-UpdLog $cand.Line
            }
            # #1406 (review): a half-done update finished again -- counted per version; from the 2nd try on it is a PROBLEM that
            # reaches the run health and the heartbeat's Update problem (never a silent nightly retry). A record that lags after
            # its sequence was applied is said the same way.
            # (the try is COUNTED only where the update really starts -- after the run gate, right before the roll, below: a
            # resume that waits behind a pipeline run never counts or alarms)
            if ($dec.PSObject.Properties['RecordLags'] -and $dec.RecordLags) {
                # (final review) the record is NEVER written here: a lag after an applied sequence most often means the post-roll
                # stopped before it (a web app roll that failed) -- writing it would mark the release installed while the web
                # app is still old. It stays the failure 'record' every run (never silent) until a release installs fully.
                Write-UpdLog ('WARNING: code: ' + $dec.Reason); $state.lastError = "code: $($dec.Reason)"; & $fail 'record' ([string]$dec.Reason)
            } elseif ("$($state.code.resumeVersion)".Trim() -and -not $dec.Act -and ($dec.Applied -or -not "$Deployed" -or (Compare-SIInvardiaVersion ("$($state.code.resumeVersion)".Trim()) ("$Deployed".Trim())) -ne 0)) {
                # (3.1.122) only when it is finished or the jobs run something else -- never because this run was told of no release
                $state.code.resumeVersion = ''; $state.code.resumeTries = '' }
            if ($dec.Hold) { $state.code.hold = $dec.Hold }
            if ($dec.PSObject.Properties['Unknown'] -and $dec.Unknown) {
                # #1677 (fail closed): the version this install runs is unknown -- counted per run in the hold itself; from the
                # 3rd run in a row it is a FAILURE on the run report (si-upd-0810), never a quiet wait
                $nUnknown = Get-SIUpdaterUnknownHoldCount -PreviousHold "$prevCodeHold"
                $state.code.hold = ('HELD (check {0} in a row): {1}' -f $nUnknown, ([string]$dec.Hold -replace '^HELD: ', ''))
                $dec.Reason = $state.code.hold
                if ($nUnknown -ge 3) {
                    $state.lastError = "code: $($state.code.hold)"
                    if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { Add-SIUpdaterFailure -Step 'manifest' -Text ([string]$state.code.hold) -Code 'si-upd-0810' }
                }
            }
            if ($dec.Applied) { Set-SIInvardiaUpdateApplied -State $state -Result $code -NowUtc $now }
            if ($dec.PSObject.Properties['Refused'] -and $dec.Refused) {
                # #1677 (ROLLBACK-MARK-1): an older version without the signed rollback mark -- stay put and report: one line, one
                # run-report failure with its code; nothing downloaded, rolled or recorded as applied, no retry in this run
                $state.code.lastAction = 'refused'; $state.code.lastReason = [string]$dec.Reason; $state.lastError = "code: $($dec.Reason)"
                Write-UpdLog ("code REFUSED: {0} -- nothing was changed" -f $dec.Reason)
                if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { Add-SIUpdaterFailure -Step 'manifest' -Text ([string]$dec.Reason) -Code ([string]$dec.Code) }
            } else { Write-UpdLog ("code: {0}" -f $dec.Reason) }
            # #1745: the 15-minute image check opens a tracked run only once it acts (an image-only release of what runs, below)
            if (-not $imgCheck) { & $track 'open' $code $dec }
            if ($SecurityOnly) {
                # #1722: nothing to install (it runs already, or it is held): the state says so and the run ends -- none of the steps of
                # a normal update. The second pass of a security release that was just installed finishes its steps
                if (-not $dec.Act -and (& $get 'SI_UPDATER_MODE') -ine 'second-pass') {
                    if ("$($dec.Hold)".Trim()) { Write-UpdLog ('a security release waits: {0}' -f "$($dec.Hold)".Trim()) }
                    . $retryOwed; & $save; return $rc
                }
                $global:SI_UpdaterSecurityRelease = $true
                if ($dec.Act) { Write-UpdLog $(if ($secPass -and $secPass.Kind -eq 'rollback') { '{0}: it is installed although updates are switched off on this install' -f $secPass.Why } else { '{0} is a security release: it is installed although updates are switched off on this install' -f $code.Version }) }
            }
            # #1493 (live 2026-11-28: an update reported "failed" while the install's run was going): a pipeline run that is
            # going decides FIRST -- before the download and the check of the package, so nothing that can fail runs while the
            # update only waits. Not for an image check (it never touches the wait mark) and not for a version that CAN be an
            # image-only patch of what runs (SEC-LANE-1: that path never waits for a run; its package decides).
            if ($dec.Act -and -not $imgCheck -and (Get-Command -Name Test-SIImageOnlyVersion -ErrorAction SilentlyContinue) -and -not (Test-SIImageOnlyVersion -Version "$($code.Version)" -Running "$Deployed").Ok) {
                $pk = & $peekGate
                if (-not $pk.Go) {
                    $gate.CodeDeferred = $true; $state.code.lastAction = 'deferred'; $state.code.lastReason = [string]$pk.Reason
                    # (review: the wait mark first -- a log line that fails can never lose it)
                    & $markWaits $pk; Write-UpdLog ("code: deferred -- {0} (nothing was downloaded)" -f $pk.Reason); & $save; return 0
                }
            }
            if ($dec.Act) {
                $global:SI_UpdaterStep = 'download'
                $pkg = & $fetchCode $code $Work
                if (-not $pkg.Ok) {
                    $stepName = if ($pkg.PSObject.Properties['Step'] -and $pkg.Step) { [string]$pkg.Step } else { 'verify' }
                    $gate.KeepWhy = 'the release {0} could not be {1}' -f $code.Version, $(if ($stepName -eq 'download') { 'downloaded' } else { 'checked' })
                    # SEC-LANE-1 (the drift reason): an image patch of what runs that was refused says so in its own record
                    if ($Store -and (Get-Command -Name Test-SIImageOnlyVersion -ErrorAction SilentlyContinue) -and (Test-SIImageOnlyVersion -Version "$($code.Version)" -Running "$Deployed").Ok -and (Get-Command -Name Save-SIUpdaterInstallStateValue -ErrorAction SilentlyContinue)) {
                        $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'ImageOnlyUpdate' -Value (ConvertTo-SIUpdaterImageOnlyValue -Result ([pscustomobject]@{ Result = 'refused'; Component = 'release'; Why = [string]$pkg.Reason }) -Version "$($code.Version)" -From "$Deployed")
                    }
                    $state.code.lastAction = 'refused'; $state.code.lastReason = $pkg.Reason; $state.lastError = "code: $($pkg.Reason)"
                    Write-UpdLog ("code REFUSED: {0} -- nothing was rolled" -f $pkg.Reason); & $fail $stepName ("code REFUSED: {0}" -f $pkg.Reason); & $save; return 1
                }
                $global:SI_UpdaterStep = 'verify'
                if ($route -eq 'community') { Write-UpdLog $pkg.Reason }
                $si = [string]$pkg.Root; $relCommit = [string]$pkg.Commit
                # framework VENDOR-ONLY-PART-1 (4): the install route asks for the signed vendor part of this version and unpacks
                # it into the release's vendor/ only after its manifest and zip verify. 404 (every customer install) = nothing;
                # never a reason to stop the code update (Get-SIVendorPart never throws). The Community route has no install key.
                if ($route -ne 'community') {
                    $vp = $null
                    if ($s['VendorPart']) { $vp = & $s.VendorPart $si "$($code.Version)" }
                    elseif ($real -and (Get-Command -Name Get-SIVendorPart -ErrorAction SilentlyContinue)) {
                        $vKey = ''; if ($s['ReadSecret']) { try { $vKey = [string](& $s.ReadSecret 'SI-Invardia-InstallKey') } catch { $vKey = '' } }
                        $vp = Get-SIVendorPart -Version "$($code.Version)" -InstallKey "$vKey".Trim() -SIRoot $si -BaseUrl $base -InstallId "$installId" -WorkDir $Work
                        $vKey = $null
                    }
                    if ($vp) { Write-UpdLog ("{0}vendor part: {1} -- {2}" -f $(if ([string]$vp.Action -in 'refused', 'error') { 'WARNING: ' } else { '' }), $vp.Action, $vp.Reason) }
                }
                # framework SEC-LANE-1: is this release IMAGE-ONLY (an image patch of what runs, the same engine code)? Then the
                # short path below: no run gate, no database or data step, the images swapped one part after the other
                $io = $null
                if ($s['ImageOnlyDecision']) { $io = & $s.ImageOnlyDecision $si "$($code.Version)" "$Deployed" }
                elseif (Get-Command -Name Get-SIUpdaterImageOnlyDecision -ErrorAction SilentlyContinue) { $io = Get-SIUpdaterImageOnlyDecision -SIRoot $si -Version "$($code.Version)" -Deployed "$Deployed" -Store $Store }
                $imageOnly = [bool]($io -and $io.ImageOnly)
                if ($io) { Write-UpdLog ("image-only: {0} -- {1}" -f $(if ($imageOnly) { 'yes, the short image-only update path' } else { 'no, the full update' }), $io.Why) }
                if ($imgCheck -and -not $imageOnly) { Write-UpdLog ('image check: {0} is not an image-only release of what runs ({1}) -- not installed by this check; the nightly update installs it' -f $code.Version, $(if ($io) { $io.Why } else { 'not decided' })); return 0 }
                if ($imgCheck) { & $track 'open' $code $dec }
                # never roll under a manual deploy; a running pipeline run holds the update (owner 2026-10-23, the run gate
                # below -- replaces the 2026-10-12 rule); a release that says it must be installed while no SI job runs at
                # all still waits for them here (SI_UPDATER_WAIT_MINUTES is that wait) -- never an image-only one
                $waitMin = 60; [void][int]::TryParse((Get-SIUpdaterSettingText -Name 'SI_Updater_WaitMinutes'), [ref]$waitMin); if ($waitMin -le 0) { $waitMin = 60 }
                $pre = if ($s['PreRoll']) { & $s.PreRoll } else { Invoke-SIUpdaterInvardiaPreRoll -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -WaitMinutes $waitMin -SIRoot $si -NoQuietWait:$imageOnly }
                if (-not $pre.Go) {
                    $gate.CodeDeferred = $true; $state.code.lastAction = 'deferred'; $state.code.lastReason = $pre.Reason
                    # (a manual deploy / a release that needs quiet: no wait mark by design -- the stage is reported first)
                    & $track 'waiting' $pre.Reason; Write-UpdLog ("code: deferred -- {0}" -f $pre.Reason); & $save; return 0
                }
                # #1344: an image check never waits in the run: a release that must be installed while nothing runs
                # (UPDATE-NEEDS-QUIET.txt) waits for the next check while a job runs -- nothing is stopped
                if ($imgCheck) {
                    $needQ = Get-SIUpdaterNeedsQuiet -SIRoot $si
                    if ($needQ) {
                        $busyNow = if ($s['ImageCheckBusy']) { @(& $s.ImageCheckBusy) } elseif ($real -and $pre.Environment) { @(Get-SIUpdaterBusyJobs -JobNames @($pre.Environment.JobNames) -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId) } else { @() }
                        if ($busyNow.Count) { Write-UpdLog ('image check: {0} must be installed while no SecurityInsight job runs ({1}) -- {2} run(s) now and are not stopped; it waits, and the next check in 15 minutes tries again' -f $code.Version, $needQ, ($busyNow -join ', ')); return 0 }
                    }
                }
                # a manual deploy of exactly this release (fast-deploy records si-installed = the released version on the
                # updater job): it runs already -- counted as applied, nothing is built or rolled twice
                $recorded = if ($pre.Environment -and $pre.Environment.Record) { "$($pre.Environment.Record.Version)".Trim() } else { '' }
                if ($recorded -and $recorded -eq "$($code.Version)") {
                    Set-SIInvardiaUpdateApplied -State $state -Result $code -NowUtc $now @rbArg
                    $global:SI_UpdaterEngineVersion = "$($code.Version)".Trim()
                    Write-UpdLog ("code: {0} is recorded as installed on this environment (a manual deploy of this release) -- nothing to roll" -f $code.Version)
                    & $track 'current' ("{0} is installed already" -f $code.Version)
                    $dec = [pscustomobject]@{ Act = $false }
                }
            }
            # 3.1.94: SecurityInsight's own roll is about to change images -- Invardia's shared image update (caj-si-image-update)
            # waits while the updater's phase mark says so; the end of the updater's run sets it back to idle (Invoke-SIUpdater).
            # A mark that does not read back = NO roll: two writers of the same images never run at once. Said, and a failure.
            if ($dec.Act) {
                $mark = $true
                if ($s['ImageUpdatePhase']) { $mark = & $s.ImageUpdatePhase 'rolling' }
                elseif ($real -and (Get-Command -Name Invoke-SIUpdaterImageUpdatePhase -ErrorAction SilentlyContinue)) { $mark = Invoke-SIUpdaterImageUpdatePhase -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob (& $nameOf 'updater') -Phase 'rolling' }
                if ($mark -is [bool] -and -not $mark -and $imgCheck -and "$global:SI_UpdaterImageUpdateRunsNow".Trim()) {
                    # 3.1.101: the image check never waits for the security image update, and never fails because it runs (it may be
                    # proving a new Microsoft image with this very execution: a failed one rolls that image back) -- deferred, said
                    $why = 'the security image update {0} runs now -- nothing was rolled; the next image check in 15 minutes tries again' -f "$global:SI_UpdaterImageUpdateRunsNow".Trim()
                    $gate.CodeDeferred = $true; $state.code.lastAction = 'deferred'; $state.code.lastReason = $why
                    & $track 'waiting' $why; Write-UpdLog ("code: deferred -- {0}" -f $why); & $save; return 0
                }
                if ($mark -is [bool] -and -not $mark) {
                    $why ='{0} -- nothing was rolled; the next update run tries again' -f $(if ("$global:SI_UpdaterImageWritesWhy".Trim()) { "$global:SI_UpdaterImageWritesWhy" } else { 'the mark that keeps the security image update away while SecurityInsight changes its images could not be written and read back' })
                    $state.code.lastAction = 'refused'; $state.code.lastReason = $why; $state.lastError = "code: $why"
                    $gate.KeepWhy = 'its install could not begin'
                    Write-UpdLog ("code: {0}" -f $why); & $fail 'roll' $why; & $save; return 1
                }
            }
            if ($dec.Act -and $imageOnly) {
                # ---- framework SEC-LANE-1: THE SHORT IMAGE-ONLY PATH (SI-UpdaterImageOnly.ps1). NO run gate (a running
                # pipeline is never waited for, held or stopped -- a running execution keeps its image), NO database, schema,
                # template or data step, NO size step: the images are built in this install's registry and swapped one part
                # after the other -- the engine jobs by digest, the web app / MCP server / sign-in front by a new revision,
                # the updater LAST. The outcome and its reason are recorded (cfg.InstallState 'ImageOnlyUpdate') and a part
                # that failed reaches Invardia; the next update run tries again.
                $global:SI_UpdaterSelfMove = $null
                $ioRes = if ($s['ImageOnlyRun']) { & $s.ImageOnlyRun $si "$($code.Version)" $relCommit $pre.Environment }
                         else { Invoke-SIUpdaterImageOnly -SIRoot $si -Version "$($code.Version)" -Commit $relCommit -Environment $pre.Environment -ResourceGroup $ResourceGroup `
                                    -AcrName $AcrName -SubscriptionId $SubscriptionId -UpdaterJob (& $nameOf 'updater') -WebApp (& $nameOf 'web') -McpApp (& $nameOf 'mcp') `
                                    -SelfOff:(Test-SIUpdaterSettingOff -Name 'SI_Updater_SelfUpdate') }
                Write-UpdLog ("image-only update {0}: {1}{2} -- {3}" -f $code.Version, $ioRes.Result, $(if ("$($ioRes.Component)".Trim()) { " at the $($ioRes.Component)" } else { '' }), $ioRes.Why)
                if ($Store -and (Get-Command -Name Save-SIUpdaterInstallStateValue -ErrorAction SilentlyContinue)) {
                    $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'ImageOnlyUpdate' -Value (ConvertTo-SIUpdaterImageOnlyValue -Result $ioRes -Version "$($code.Version)" -From "$Deployed")
                }
                if ([int]$ioRes.Code -eq 0) {
                    Set-SIInvardiaUpdateApplied -State $state -Result $code -NowUtc $now @rbArg; $siNow = $si; $runs = $code.Version
                    $global:SI_UpdaterEngineVersion = "$($code.Version)".Trim()
                    & $track 'applied' $code.Version
                    $global:SI_UpdaterApplied = $global:SI_UpdaterEngineVersion   # #1735: this run installed it (its own report)
                    if ("$($ioRes.Result)" -ne 'done') { $state.lastError = ("code: image-only update {0}: {1}" -f $code.Version, $ioRes.Why); if ("$($ioRes.Component)" -ne 'revisions') { $state.code['unfinished'] = 'post-roll' + (& $unchecked) } }
                    # SI #1414: the images run, but it is NOT proven that only the newest revision answers -- the run FAILS
                    if ("$($ioRes.Component)" -eq 'revisions') { $rc = 1 }
                    if ("$($ioRes.Component)" -eq 'revisions') { $global:SI_UpdaterNotProven = $true }
                    # #1262: the updater moved itself LAST onto the release's image -- its post-roll steps run in that code in
                    # the post-roll run, started at the end of this run (as after the full update)
                    if ($ioRes.PSObject.Properties['SelfAction'] -and [string]$ioRes.SelfAction -eq 'rolled') { $gate.SecondPass = $true }
                } else {
                    $rc = 1; $state.code.lastReason = [string]$ioRes.Why
                    $state.lastError = ("code: image-only update {0} {1} at the {2}: {3}" -f $code.Version, $ioRes.Result, $ioRes.Component, $ioRes.Why)
                }
                # owner 2026-11-14 ("when swap works we remove old") + the framework IMAGE-PRUNE amendment (Invardia 2026-11-14:
                # the previous image goes only AFTER A JOB HAS SUCCEEDED ON THE NEW IMAGE): a swap that read back HEALTHY in every
                # part deletes NOTHING now -- it is recorded as a pending clean-up, which a later updater run proves and does; a
                # swap that is not healthy records nothing and deletes nothing
                $ioHealthy = [bool]([int]$ioRes.Code -eq 0 -and "$($ioRes.Result)" -eq 'done')
                $imageOnlyRan = $true
                if ($s['ImageOnlyPrune']) { $null = & $s.ImageOnlyPrune $ioHealthy }
                elseif ($real -and (Get-Command -Name Invoke-SIUpdaterImageOnlyPruneStep -ErrorAction SilentlyContinue)) {
                    $null = Invoke-SIUpdaterImageOnlyPruneStep -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Healthy $ioHealthy `
                                -UpdaterJob (& $nameOf 'updater') -Get $get -Store $Store -Version "$($code.Version)" -Apps @((& $nameOf 'web'), (& $nameOf 'mcp'))
                }
                # #1344: after the image check's swap -- this job onto the updater's image, then EVERY job's image digest read back
                # against the digest its build produced (framework RELEASE-DRYRUN-1 case (h)); not proven = the run fails, said why
                if ($imgCheck -and [int]$ioRes.Code -eq 0) {
                    if ($s['ImageCheckJob']) { $null = & $s.ImageCheckJob } elseif ($real -and (Get-Command -Name Invoke-SIUpdaterImageCheckJob -ErrorAction SilentlyContinue)) { $null = Invoke-SIUpdaterImageCheckJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -UpdaterJob (& $nameOf 'updater') }
                    # #1413: then a deleted user-assigned identity taken off SI's jobs and apps (fail closed, read back; never fails the run)
                    if ($s['DeadIdentities']) { $null = & $s.DeadIdentities } elseif ($real -and (Get-Command -Name Invoke-SIUpdaterDeadIdentities -ErrorAction SilentlyContinue)) { $null = Invoke-SIUpdaterDeadIdentities -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup }
                    $proof = if ($s['DigestProof']) { & $s.DigestProof "$($code.Version)" } elseif ($real -and (Get-Command -Name Invoke-SIImageCheckDigestProof -ErrorAction SilentlyContinue)) { Invoke-SIImageCheckDigestProof -Version "$($code.Version)" -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -LoginServer $(if ($pre.Environment) { [string]$pre.Environment.LoginServer } else { '' }) } else { $null }
                    if ($proof) {
                        foreach ($pl in @($proof.Lines)) { Write-UpdLog ('digest read-back: ' + $pl) }
                        Write-UpdLog ('image check: digest read-back -- ' + $proof.Why)
                        if (-not $proof.Ok) { $rc = 1; $global:SI_UpdaterNotProven = $true; $state.lastError = ('code: image-only update {0}: the digest read-back did not prove it -- {1}' -f $code.Version, $proof.Why); & $fail 'post-roll' $state.lastError }
                    }
                }
                $roll = [pscustomobject]@{ Code = [int]$ioRes.Code; Held = $false; Reason = ''; ImageOnly = $true }
                $dec = [pscustomobject]@{ Act = $false }
            }
            if ($dec.Act) {
                # 2026-10-23: never under a running pipeline run -- the run gate, before the database step and the roll
                $gr = & $passGate
                if (-not $gr.Go) {
                    $gate.CodeDeferred = $true; $state.code.lastAction = 'deferred'; $state.code.lastReason = [string]$gr.Reason
                    # (review: the wait mark first -- a log line that fails can never lose it)
                    & $markWaits $gr; Write-UpdLog ("code: deferred -- {0}" -f $gr.Reason); & $save; return 0
                }
                & $beat ('installing {0}' -f $code.Version)
                # ROLLBACK (Invardia 2026-12-23, DATA-SI3-B004): before the jobs go to a release OLDER than the one that recorded the
                # settings write block (that web app writes cfg.Setting directly), THIS release lifts only the block it recorded --
                # audited, read back. The lift must succeed BEFORE the swap: a failed lift = nothing rolled, one clear line, the
                # failure on the run report. A forward update finds nothing to do here.
                if (Get-Command -Name Invoke-SIUpdaterSettingDenyLiftForRollback -ErrorAction SilentlyContinue) {
                    $denyLift = if ($s['DenyLift']) { & $s.DenyLift "$($code.Version)" } else { Invoke-SIUpdaterSettingDenyLiftForRollback -Store $Store -SIRoot $SIRoot -TargetVersion "$($code.Version)" -Log { param($m) Write-UpdLog $m } }
                    if ($denyLift -and -not $denyLift.Ok) {
                        $state.code.lastAction = 'refused'; $state.code.lastReason = [string]$denyLift.Line; $state.lastError = "code: $($denyLift.Line)"
                        Write-UpdLog ('WARNING: ' + [string]$denyLift.Line); & $fail 'roll' ([string]$denyLift.Line); & $save
                        return 0
                    }
                }
                # (3.1.115) the same for the SETTINGS the older release does not know: its jobs do not start on such a row. Kept aside in the
                # settings move's record (a person's own too -- it comes back as it was), read back; not done = nothing rolled.
                $takeBack = $null
                if (Get-Command -Name Invoke-SIDataMoveTakeBackForRollback -ErrorAction SilentlyContinue) {
                    $takeBack = if ($s['TakeBack']) { & $s.TakeBack "$($code.Version)" } else { Invoke-SIDataMoveTakeBackForRollback -Store $Store -TargetVersion "$($code.Version)" -Log { param($m) Write-UpdLog $m } }
                    if ($takeBack -and -not $takeBack.Ok) {
                        $state.code.lastAction = 'refused'; $state.code.lastReason = [string]$takeBack.Line; $state.lastError = "code: $($takeBack.Line)"
                        Write-UpdLog ('WARNING: ' + [string]$takeBack.Line); & $fail 'roll' ([string]$takeBack.Line); & $save
                        return 0
                    }
                }
                # IMAGE-PRUNE: what ran until now, as the install records it on its jobs and apps -- read BEFORE anything is rolled
                # (SI-UpdaterImagePrune.ps1), for the release record's history only (owner 2026-11-16: current only -- it keeps no
                # image). The clean-up itself runs after a healthy post-roll below.
                $imgBefore = $null
                if ($s['ImageSnapshot']) { $imgBefore = & $s.ImageSnapshot }
                elseif ($real -and (Get-Command -Name Get-SIUpdaterImageSnapshot -ErrorAction SilentlyContinue)) {
                    try {
                        $imgLogin = if ($pre.Environment -and "$($pre.Environment.LoginServer)") { [string]$pre.Environment.LoginServer } else { [string](Get-SIUpdaterRegistry -AcrName $AcrName -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup).loginServer }
                        $imgBefore = Get-SIUpdaterImageSnapshot -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -LoginServer $imgLogin -UpdaterJob (& $nameOf 'updater')
                    } catch { $imgBefore = [pscustomobject]@{ Ok = $false; Refs = @(); Reason = $_.Exception.Message } }
                }
                # live 2026-11-12: the updater's own move is planned NOW and carried out by the release's update script right
                # after its engine roll reads back healthy (its step 4b) -- no longer the run's last step; a roll that does not
                # read back healthy never moves it. Seam (tests): SelfMove { param($Plan, $Tag) } -> the self-roll result.
                $global:SI_UpdaterSelfMove = $null
                if ((Get-Command -Name New-SIUpdaterSelfMovePlan -ErrorAction SilentlyContinue) -and ($pre.Environment -or $s['SelfMove'])) {
                    $global:SI_UpdaterSelfMove = New-SIUpdaterSelfMovePlan -SIRoot $si -Version "$($code.Version)" -Commit $relCommit -Environment $pre.Environment `
                        -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -UpdaterJob (& $nameOf 'updater') `
                        -SelfOff:(Test-SIUpdaterSettingOff -Name 'SI_Updater_SelfUpdate') -SelfRoll $s['SelfMove']
                }
                # #1406 (review round 2): a half-done update FINISHED again -- counted HERE, where it really starts (the run gate
                # passed, the release script runs next), and saved before the roll: a run stopped in it still counts. From
                # the 2nd try on it is said as a warning at once, and raised as the failure 'resume' only when this try fails
                # too (a try that succeeds clears the count -- never an alarm for a repaired install)
                $resumeTries = 0; $webOnly = [bool]($dec.PSObject.Properties['WebOnly'] -and $dec.WebOnly)
                if ($dec.PSObject.Properties['Resume'] -and $dec.Resume) {
                    if ([string]$state.code.resumeVersion -eq [string]$code.Version) { [void][int]::TryParse([string]$state.code.resumeTries, [ref]$resumeTries) }
                    $resumeTries++; $state.code.resumeVersion = [string]$code.Version; $state.code.resumeTries = [string]$resumeTries
                    if ($resumeTries -ge 2) { Write-UpdLog ('WARNING: the update to {0} did not finish {1} time(s) before (the install still records {2}) -- it is finished now' -f $code.Version, ($resumeTries - 1), $global:SI_UpdaterRecordedVersion) }
                    & $save
                }
                # FLEET-STATUS-1 (Invardia 2026-11-27): the roll swaps the jobs -- the heartbeat among them -- so a heartbeat on
                # the NEW version can go out before this run ends. The state row says "installing <version>" BEFORE the roll
                # (the heartbeat sends no result for it, never the previous run's "nothing-to-do"), and the result goes into it
                # the moment the install is decided (below), before the run's long tail (old images, sizes, templates).
                if (Get-Command -Name Set-SIInvardiaUpdateInProgress -ErrorAction SilentlyContinue) { Set-SIInvardiaUpdateInProgress -State $state -Version "$($code.Version)" -NowUtc $now; & $save }
                # #405: ring 1 (internal) gets the release's templates installed directly, exactly as on the ring channel
                # what the run holds already (an earlier release's pending item, a check): none of it is a failure of this roll
                $failsBefore = if (Get-Command -Name Get-SIUpdaterFailures -ErrorAction SilentlyContinue) { @(Get-SIUpdaterFailures).Count } else { 0 }
                # 3.1.122: the engine and the database are on this release already -- neither is touched again, only the missing parts below
                if ($webOnly) {
                    $roll = [pscustomobject]@{ Code = 0; Held = $false; Reason = '' }
                    Write-UpdLog ('code: the engine jobs and the database are on {0} -- only the web app, the MCP server and the updater are updated now' -f $code.Version)
                } else {
                $roll = Invoke-SIUpdaterRoll -SIRoot $si -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Store $Store `
                            -AcceptFingerprint $AcceptFingerprint -TemplatesFollowChannel:$channel -InstallTemplatesDirect:($ringPick.Ring -eq 1) `
                            -Version "$($code.Version)" -Commit $relCommit `
                            -WebApp (& $nameOf 'web') `
                            -McpApp (& $nameOf 'mcp') `
                            -UpdaterJob (& $nameOf 'updater') `
                            -SelfOff:(Test-SIUpdaterSettingOff -Name 'SI_Updater_SelfUpdate')
                }
                # (3.1.115) a rollback that did not roll: the jobs still run the newer release, so its settings go back into the table
                # (nothing is written while one job runs the older one)
                if ($takeBack -and $takeBack.Count -and ($roll.Held -or $roll.Code -ne 0) -and (Get-Command -Name Invoke-SIUpdaterDataMovePostRoll -ErrorAction SilentlyContinue)) {
                    $null = Invoke-SIUpdaterDataMovePostRoll -Env $Env -Store $Store -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
                }
                # FLEET-STATUS-1: the result into the state row AT ONCE, before anything else this run does (the heartbeat on the
                # new version reads it): Held / failed here; succeeded or failed after the post-roll below
                $saveResult = { if (Get-Command -Name Set-SIInvardiaUpdateInProgress -ErrorAction SilentlyContinue) { Set-SIInvardiaUpdateInProgress -State $state -Clear }; & $save }
                if ($roll.Held) {
                    $state.code.hold = $roll.Reason; & $track 'waiting' $roll.Reason
                    # #1406 (review): a roll that was HELD did not try -- its count is taken back (only an attempt that rolls counts)
                    if ($resumeTries -gt 0) {
                        $back = $resumeTries - 1
                        $state.code.resumeTries = $(if ($back -gt 0) { [string]$back } else { '' }); if ($back -le 0) { $state.code.resumeVersion = '' }
                        $resumeTries = 0
                    }
                    & $saveResult
                }
                elseif ($roll.Code -eq 0) {
                    if (-not $webOnly) { Set-SIInvardiaUpdateApplied -State $state -Result $code -NowUtc $now @rbArg }; $siNow = $si; $runs = $code.Version
                    # the engine version this install runs from now on -- reported by THIS run, not only from the next one
                    $global:SI_UpdaterEngineVersion = "$($code.Version)".Trim()
                    & $track 'applied' $code.Version
                    $global:SI_UpdaterApplied = $global:SI_UpdaterEngineVersion   # #1735: this run installed it (its own report)
                    # owner 2026-11-09: the code rolled; a template change of this release that waits for an Admin is recorded
                    # as pending (the Settings page shows it; an accept by fingerprint publishes it on a later run, below)
                    $pendLine = if ($roll.PSObject.Properties['TemplatesPending']) { "$($roll.TemplatesPending)".Trim() } else { '' }
                    if ($pendLine) { $state.templates.hold = $pendLine; $state.templates.pendingFingerprint = [string]$roll.TemplatesPendingFingerprint }
                    elseif (-not $webOnly) { $state.templates.pendingFingerprint = '' }
                    # the code is in, its templates are not: they are tried again on their own by the next runs (3c), and the page says so
                    $tplFail = if ($roll.PSObject.Properties['TemplatesFailed']) { "$($roll.TemplatesFailed)".Trim() } else { '' }
                    if (-not $webOnly) { $state.templates.owedVersion = $(if ($tplFail) { [string]$code.Version } else { '' }) }
                    & $beat 'the web app and the updater itself'
                    # Pro: the web app + MCP server, the installed record, then the updater itself -- as the ring channel does
                    $post = if ($s['PostRoll']) { & $s.PostRoll $si $code.Version $relCommit }
                            else { Invoke-SIUpdaterInvardiaPostRoll -SIRoot $si -Version $code.Version -Commit $relCommit -Environment $pre.Environment -ResourceGroup $ResourceGroup `
                                       -AcrName $AcrName -SubscriptionId $SubscriptionId -UpdaterJob (& $nameOf 'updater') `
                                       -WebApp (& $nameOf 'web') `
                                       -McpApp (& $nameOf 'mcp') `
                                       -SelfOff:(Test-SIUpdaterSettingOff -Name 'SI_Updater_SelfUpdate') }
                    Write-UpdLog ("code: {0}" -f $post.Text)
                    # (one decision, Get-SIUpdaterPostRollOutcome: the post-roll check and the second pass exactly as before;
                    # #1406's resume count is its own outcome beside them)
                    $pro = Get-SIUpdaterPostRollOutcome -PostCode ([int]$post.Code) -SelfAction $(if ($post.PSObject.Properties['SelfAction']) { [string]$post.SelfAction } else { '' }) -ResumeTries $resumeTries
                    # #1735: the release IS installed -- a later step did not finish ($state.code.unfinished), never a failed update
                    if ($pro.PostRollFailed) { $state.code['unfinished'] = 'post-roll' + (& $unchecked) }
                    # 3.1.122: the engine runs the release, the web app does not: the next run finishes it (it reads this mark)
                    if ($pro.PostRollFailed) { $state.code.resumeVersion = [string]$code.Version }
                    if ($pro.PostRollFailed) { $rc = 1; $state.lastError = "code: $($post.Text)"; & $fail 'post-roll' ([string]$post.Text) }
                    # the updater moved onto this release: its update steps run in the second update, started at the end of this run
                    elseif ($pro.SecondPass) { $gate.SecondPass = $true }
                    # #1406: the finished try clears its count; a try that failed again from the 2nd on is the failure 'resume'
                    if ($pro.ClearResume) { $state.code.resumeVersion = ''; $state.code.resumeTries = '' }
                    # 3.1.122: from the 3rd attempt on (the update itself + 2 more) the page and the report name the part and since when
                    if ($pro.FailResume -and $webOnly) {
                        $parts = if ($s['PartVersions']) { @(& $s.PartVersions) } elseif ($real) {
                            foreach ($pp in @(@('web', 'web'), @('mcp', 'mcp'), @('updater', 'updater'))) {
                                $pr = $null
                                try { $pr = if ($pp[0] -eq 'updater') { Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider ('Microsoft.App/jobs/' + (& $nameOf 'updater'))) } else { Get-SIUpdaterContainerApp -App (& $nameOf $pp[1]) -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId } } catch { $pr = $null }
                                [pscustomobject]@{ Part = $pp[0]; Resource = $pr }
                            } } else { @() }
                        $oldParts = Get-SIUpdaterOldParts -Version "$($code.Version)" -Parts @($parts) -SinceUtc $state.code.appliedUtc -Attempts ($resumeTries + 1) -Why ([string]$post.Text)
                        $state.lastError = $oldParts.Short; Write-UpdLog ('WARNING: ' + $oldParts.Text); & $fail 'resume' $oldParts.Text
                    }
                    elseif ($pro.FailResume) { & $fail 'resume' ('the update to {0} did not finish {1} times (the install still records {2})' -f $code.Version, $resumeTries, $global:SI_UpdaterRecordedVersion) }
                    # SI #1414: the update's last step did not prove that only the newest revision answers -- the run FAILS (the
                    # release IS installed and is not installed again; the step wrote its own failure report, the post-roll run
                    # checks once more, and the heartbeat's Update.revisions + Invardia's daily check show it until it is fixed)
                    if ($post.Code -eq 0 -and $post.PSObject.Properties['RevisionsOk'] -and -not $post.RevisionsOk) { $rc = 1; $state.lastError = ('code: {0}' -f $post.RevisionsText); $global:SI_UpdaterNotProven = $true; $state.code['unfinished'] = '' }
                    if ($tplFail) { $rc = 1; $state.lastError = ('templates: {0} is installed, but its templates are not: {1} -- the next update tries only the templates again{2}' -f $code.Version, $tplFail, $(if ("$($state.lastError)".Trim()) { '. Also: ' + "$($state.lastError)".Trim() } else { '' })) }
                    # FLEET-STATUS-1: the install is decided -- its result (applied, or the post-roll's error) is in the state row now
                    & $saveResult
                    # IMAGE-PRUNE (owner 2026-11-16, current only): ONLY after the update AND its read-back ended well (the engine roll
                    # verified, the post-roll healthy): the install's own registry keeps ONLY what runs now -- no previous release;
                    # one line per repository and per image. Never fails the update (SI-UpdaterImagePrune.ps1; SI_Updater_ImagePrune = off turns it off).
                    if ($post.Code -eq 0) {
                        & $beat 'old images'
                        if ($s['ImagePrune']) { $null = & $s.ImagePrune $imgBefore }
                        elseif ($real -and (Get-Command -Name Invoke-SIUpdaterImagePruneStep -ErrorAction SilentlyContinue)) {
                            $null = Invoke-SIUpdaterImagePruneStep -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Healthy $true `
                                        -Before $imgBefore -Version "$($code.Version)" -PreviousVersion "$Deployed" -UpdaterJob (& $nameOf 'updater') -Get $get `
                                        -ReadSecret $s['ReadSecret'] -WriteSecret $s['WriteSecret'] -Store $Store
                        }
                    }
                }
                else {
                    $rc = [int]$roll.Code; $state.lastError = $(if ($roll.Reason) { "code: $($roll.Reason)" } else { "code: the roll failed (exit $($roll.Code)); the jobs were restored" })
                    # the database / templates / build / roll step recorded its own failure (Invoke-SIUpdaterRoll); this only when none
                    # of THIS roll did -- a warning, or anything recorded before the roll began, never counts
                    if ((Get-Command -Name Get-SIUpdaterFailures -ErrorAction SilentlyContinue) -and -not @(Get-SIUpdaterRollFailures -Failures @(Get-SIUpdaterFailures) -Skip $failsBefore).Count) { & $fail 'roll' $state.lastError }
                    if ($resumeTries -ge 2) { & $fail 'resume' ('the update to {0} did not finish {1} times (the install still records {2})' -f $code.Version, $resumeTries, $global:SI_UpdaterRecordedVersion) }
                    # 3.1.121: an update that is HELD says so in the install's own web app, with the settings' names -- never "the roll
                    # failed" (nothing was built or rolled); the next run clears it at its start
                    if ((Get-Command -Name Get-SIUpdaterFailures -ErrorAction SilentlyContinue) -and (Get-Command -Name Get-SIUpdaterHoldShort -ErrorAction SilentlyContinue)) {
                        $heldShort = Get-SIUpdaterHoldShort -Failures @(Get-SIUpdaterRollFailures -Failures @(Get-SIUpdaterFailures) -Skip $failsBefore)
                        if ($heldShort) { $state.lastError = $heldShort }
                    }
                    # FLEET-STATUS-1: the failed install is in the state row at once (the jobs were restored)
                    & $saveResult
                }
            }
        }
        # #756: NO NEW CODE THIS RUN (the ring's release is applied already, held, or not asked) -- the sizes the customer's
        # settings set still apply on every daily run, not only when new code is installed (live 2026-10-19: S2 set, the code
        # current, the database stayed S3). Only the size steps run (Invoke-SIUpdaterSizingPass: SQL database, jobs, web app);
        # nothing is built or rolled. A roll that ran this run sized them already. Never fails the run.
        if (-not $imgCheck -and (-not $roll -or $roll.Held)) {
            # held: a manual step Invardia named (Action hold), the forward-only / minimum-version rule
            $isHeld = [bool]($code -and $code.Action -eq 'hold') -or [bool]($dec -and $dec.PSObject.Properties['Hold'] -and $dec.Hold) -or [bool]($roll -and $roll.Held)
            $why = if ($code -and $code.Action -in @('update', 'current') -and -not $isHeld) { "the code is current ({0})" -f $(if ("$global:SI_UpdaterEngineVersion".Trim()) { "$global:SI_UpdaterEngineVersion".Trim() } else { "$($code.Version)" }) }
                   elseif ($isHeld) { 'no new code is installed this run (the code update is held)' }
                   else { 'no new code is installed this run' }
            # 2026-10-23: the size step changes the install too (the SQL tier, the jobs) -- never under a running pipeline run
            $grS = & $passGate
            if (-not $grS.Go) { Write-UpdLog ("sizes: not checked now -- {0}" -f $grS.Reason); & $markWaits $grS }
            elseif ($s['SizingPass']) { & $beat 'the sizes'; $null = & $s.SizingPass $why }
            # (a test that brings no seam never runs the real update script against Azure)
            elseif (-not (Get-Module -Name Pester)) { & $beat 'the sizes'; $null = Invoke-SIUpdaterSizingPass -SIRoot $SIRoot -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Store $Store -Why $why }
        }
        # SI #1414: NO CODE INSTALLED THIS RUN (current, held, nothing asked) -- the last step still runs on every updater run, so
        # an older revision that still answers is tried again every night (only reads when all is right). Not proven = the run
        # FAILS, said (the step writes the failure report). An image check (every 15 minutes) leaves it to the nightly run.
        if (-not $imgCheck -and (-not $roll -or $roll.Held)) {
            $rvn = if ($s['Revisions']) { & $s.Revisions }
                   elseif (Get-Command -Name Invoke-SIUpdaterSingleRevisionStep -ErrorAction SilentlyContinue) { Invoke-SIUpdaterSingleRevisionStep -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -Apps @((& $nameOf 'web'), (& $nameOf 'mcp')) }
                   else { $null }
            if ($rvn -and -not $rvn.Ok) { $rc = 1; $state.lastError = ('code: {0}' -f $rvn.Text); $global:SI_UpdaterNotProven = $true }
        }
        # #350 (c): nothing rolled this run, but an earlier run could not move the updater itself -- try that again (the image
        # in the registry; a failed build is rebuilt with the next release). A failure here never fails the run.
        if (-not $imgCheck -and -not $siNow -and -not (Test-SIUpdaterSettingOff -Name 'SI_Updater_SelfUpdate')) {
            # an updater that still owes a signed step back: the version stepped back to, while the jobs run it
            $stepTo = if ("$($state.code.rolledBackFrom)".Trim() -and "$($state.code.appliedVersion)".Trim() -and "$runs".Trim() -and (Compare-SIInvardiaVersion "$runs" "$($state.code.appliedVersion)") -eq 0) { [string]$state.code.appliedVersion } else { '' }
            if ($s['SelfRetry']) { $null = & $s.SelfRetry } else { $null = Invoke-SIUpdaterInvardiaSelfRetry -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId `
                                                                        -UpdaterJob (& $nameOf 'updater') -StepBackTo $stepTo }
        }

        # ---- 3b. a template change that waited while the code rolled, accepted since (a test seam: -AcceptFingerprint; the Template releases page publishes through the templates job) ----
        # (owner 2026-11-09: the code never waited for it; an Admin's accept on the Template releases page publishes it through
        # the templates job instead). Only for the release the jobs run now; nothing waits = nothing done. Still waiting = said
        # again in the update state (the template check of this run cleared its hold line).
        $pendFp = [string]$state.templates.pendingFingerprint
        if ($pendFp -and $Store -and (Get-Command -Name Read-SIUpdaterTemplateFingerprint -ErrorAction SilentlyContinue) -and (Read-SIUpdaterTemplateFingerprint -Store $Store) -eq $pendFp) {
            Write-UpdLog 'configuration templates: the template change that waited is in force now'
            $state.templates.pendingFingerprint = ''; $pendFp = ''
        }
        $pendAccepted = [bool]($pendFp -and "$AcceptFingerprint".Length -ge 12 -and $pendFp.StartsWith("$AcceptFingerprint", [StringComparison]::OrdinalIgnoreCase))
        if ($pendFp -and -not $pendAccepted -and -not "$($state.templates.hold)".Trim()) {
            $state.templates.hold = 'the template change of the release the jobs run waits for an Admin (fingerprint {0}): accept it on the Template releases page' -f $pendFp.Substring(0, [Math]::Min(12, $pendFp.Length))
        }
        if (-not $imgCheck -and $pendAccepted -and $Store -and -not $siNow -and
            $code -and $code.Action -in @('update', 'current') -and $runs -and (Compare-SIInvardiaVersion $code.Version $runs) -eq 0 -and (& $templatesGo)) {
            try {
                $cf = & $fetchCode $code (Join-Path $Work 'installed') ('installed-' + $runs) -Quiet
                if ($cf.Ok) { $siNow = [string]$cf.Root }
                if ($siNow) {
                    $pt = Invoke-SIUpdaterPendingTemplates -SIRoot $siNow -Store $Store -AcceptFingerprint $AcceptFingerprint
                    Write-UpdLog ("configuration templates: {0}" -f $pt.Reason)
                    if ($pt.Done) { $state.templates.pendingFingerprint = ''; $state.templates.hold = '' }
                    else { $state.templates.hold = $pt.Reason; if ($pt.Fingerprint) { $state.templates.pendingFingerprint = $pt.Fingerprint } }
                } else { Write-UpdLog ("configuration templates: the template change that waits is not published now -- the release {0} could not be read ({1}); the next run tries again" -f $runs, $cf.Reason) }
            } catch { $state.lastError = "templates: $($_.Exception.Message)"; Write-UpdLog ("configuration templates FAILED: {0}" -f $_.Exception.Message); & $fail 'templates' ("configuration templates FAILED: {0}" -f $_.Exception.Message); $rc = 1 }
        }

        # ---- 3c. the templates of the release the jobs run, which could not be written when its code went in: only they are tried again ----
        . $retryOwed

        # ---- 4. templates: a newer pack, through the gate with the code the jobs run ----
        if ($tpl -and $tpl.Action -eq 'update' -and (& $templatesGo)) {
            $installed = ''; $packRead = $true; $packErr = ''
            try { $installed = [string](Read-SIUpdaterInstalledPack -Store $Store) } catch { $packRead = $false; $packErr = $_.Exception.Message }
            # #1677: the pack to compare with is the one the install has (an admin's local rollback included); the one this
            # updater last applied only when the install names none
            $tplFrom = if (ConvertTo-SIUpdaterVersionText $installed) { ConvertTo-SIUpdaterVersionText $installed } else { ConvertTo-SIUpdaterVersionText ([string]$state.templates.appliedVersion) }
            if (-not $packRead) {
                # #1677 (fail closed): the installed pack could not be read -- this run stages no pack; the next run checks again
                Write-UpdLog ("templates: the installed template pack could not be read ({0}) -- no pack is staged this run; the next run checks again" -f $packErr)
            } elseif ($installed -and (Compare-SIInvardiaVersion $tpl.Version $installed) -eq 0) {
                Set-SIInvardiaUpdateApplied -State $state -Result $tpl -NowUtc $now
                Write-UpdLog ("templates: pack {0} is installed already" -f $installed)
            } elseif ($tplFrom -and (Compare-SIInvardiaVersion $tpl.Version $tplFrom) -lt 0 -and -not (Test-SIUpdaterSignedRollbackMark -Manifest $tpl.Manifest)) {
                # #1677 (ROLLBACK-MARK-1): an older pack only with the signed rollback mark -- stay put and report, nothing staged
                $why = "Invardia names template pack {0} (sequence {1}), older than the {2} this install has, and its signed manifest does not mark it as a rollback -- the install keeps {2}" -f $tpl.Version, $tpl.Sequence, $tplFrom
                $state.templates.lastAction = 'refused'; $state.templates.lastReason = $why; $state.lastError = "templates: $why"
                Write-UpdLog ("templates REFUSED: {0} -- nothing was changed" -f $why)
                if (Get-Command -Name Add-SIUpdaterFailure -ErrorAction SilentlyContinue) { Add-SIUpdaterFailure -Step 'template-pack' -Text $why -Code 'si-upd-0809' }
            } else {
                $f = Save-SIInvardiaUpdateFile -Result $tpl -OutDir $Work -Seams $s
                if (-not $f.Ok) { $state.templates.lastAction = 'refused'; $state.templates.lastReason = $f.Reason; $state.lastError = "templates: $($f.Reason)"; Write-UpdLog ("templates REFUSED: {0}" -f $f.Reason); & $fail 'template-pack' ("templates REFUSED: {0}" -f $f.Reason); $rc = 1 }
                else {
                    # the pack under the name and with the sha256sum line the release's publish script expects
                    $names = Get-SIFeedTemplatePackNames -PackVersion $tpl.Version
                    $pack = Join-Path $Work $names.Pack
                    if ($f.Path -ne $pack) { Move-Item -LiteralPath $f.Path -Destination $pack -Force }
                    [IO.File]::WriteAllText("$pack.sha256", (Format-SIFeedChecksum -Hash $f.Sha256 -ArchiveName $names.Pack), (New-Object System.Text.UTF8Encoding($false)))
                    if (-not $siNow -and $code -and $code.Action -in @('update', 'current') -and $runs -and (Compare-SIInvardiaVersion $code.Version $runs) -eq 0) {
                        $cf = & $fetchCode $code (Join-Path $Work 'installed') ('installed-' + $runs) -Quiet
                        if ($cf.Ok) { $siNow = [string]$cf.Root }
                    }
                    if (-not $siNow) {
                        $state.templates.hold = ("HELD: template pack {0} is released, but the code the jobs run ({1}) is not the ring's release -- update the code first" -f $tpl.Version, $(if ($runs) { $runs } else { 'unknown' }))
                        Write-UpdLog ("templates: {0}" -f $state.templates.hold)
                    } else {
                        try {
                            $g = Invoke-SIUpdaterTemplatePackGate -SIRoot $siNow -Store $Store -PackFile $pack -PackVersion $tpl.Version -RingKey ('r{0}' -f $tpl.Ring) -Origin feed -Deployed $runs -AcceptFingerprint $AcceptFingerprint `
                                -ManifestB64 $(if ($tpl.PSObject.Properties['ManifestB64']) { [string]$tpl.ManifestB64 } else { '' }) -Signature $(if ($tpl.PSObject.Properties['Signature']) { [string]$tpl.Signature } else { '' }) -KeyId ([string]$tpl.KeyId)
                            Write-UpdLog ("templates: {0}" -f $g.Reason)
                            if ($g.Action -eq 'published') { Set-SIInvardiaUpdateApplied -State $state -Result $tpl -NowUtc $now } else { $state.templates.hold = $g.Reason }
                        } catch { $state.lastError = "templates: $($_.Exception.Message)"; Write-UpdLog ("templates FAILED: {0}" -f $_.Exception.Message); & $fail 'template-pack' ("templates FAILED: {0}" -f $_.Exception.Message); $rc = 1 }
                    }
                }
            }
        }

        # ---- 5. framework IMAGE-PRUNE amendment (Invardia 2026-11-14): THE PENDING CLEAN-UP of an earlier image-only swap, on every
        # run that did not swap itself -- proven first (each swapped job SUCCEEDED on its new image since the swap, the web app's
        # new revision healthy), only then the old images go (only what runs stays); not proven = everything kept, one line.
        # A run that swapped this time only recorded its swap (above). No pending record = nothing, nothing said.
        if (-not $imageOnlyRan -and -not $imgCheck) {
            if ($s['ImageOnlyPendingPrune']) { $null = & $s.ImageOnlyPendingPrune }
            elseif ($real -and $Store -and (Get-Command -Name Invoke-SIUpdaterImageOnlyPendingPrune -ErrorAction SilentlyContinue)) {
                $null = Invoke-SIUpdaterImageOnlyPendingPrune -ResourceGroup $ResourceGroup -AcrName $AcrName -SubscriptionId $SubscriptionId -Store $Store `
                            -UpdaterJob (& $nameOf 'updater') -Get $get -ReadSecret $s['ReadSecret'] -WriteSecret $s['WriteSecret']
            }
        }
    } catch {
        if ($imgCheck -and (Get-Command -Name Stop-SIUpdaterQuiet -ErrorAction SilentlyContinue)) { Stop-SIUpdaterQuiet -Flush }
        # #1493: an error WHILE the code update defers for a running run (its wait was decided) is said, never a failed update --
        # nothing was changed, and the pipeline runner starts the update again once the run has ended. (review: only a deferral
        # made by THIS run counts -- $gate.CodeDeferred, set at the three points where this run defers the code; a 'deferred'
        # kept in the saved state from an earlier run never hides this run's failure)
        if ($gate.CodeDeferred) {
            try { Write-UpdLog ("WARNING: the update waits for the run; recording its wait met an error ({0}) -- nothing was changed" -f (Hide-SIInvardiaSecret $_.Exception.Message)) } catch { }
            try { & $save } catch { }
            return 0
        }
        $state.lastError = (Hide-SIInvardiaSecret $_.Exception.Message)
        # (an error before the install step, with an update still to install or not known: it goes on waiting)
        if (-not $gate.Cleared -and (-not $dec -or $dec.Act) -and -not $gate.KeepWhy) { $gate.KeepWhy = 'an error came before its install step' }
        Write-UpdLog ("updates from Invardia FAILED: {0}" -f $state.lastError)
        & $fail $(if ("$global:SI_UpdaterStep".Trim()) { "$global:SI_UpdaterStep" } else { 'updater' }) $state.lastError
        $rc = 1
    }
    # FLEET-STATUS-1 (review B): the run is over -- the "installing" mark NEVER outlives it. A roll or post-roll that THREW
    # skipped its own result save: cleared here, the row then carries the error alone and the heartbeat reads 'failed' at
    # once (never null for up to UpdateInProgressMaxHours)
    if (Get-Command -Name Set-SIInvardiaUpdateInProgress -ErrorAction SilentlyContinue) { Set-SIInvardiaUpdateInProgress -State $state -Clear }
    # #1735: what this run's own report says -- the release is installed and a later step threw; or the run reached its end
    if ($global:SI_UpdaterNotProven) { $state.code['unfinished'] = '' }
    elseif ($rc -ne 0 -and "$global:SI_UpdaterApplied".Trim() -and -not "$($state.code['unfinished'])".Trim()) { $state.code['unfinished'] = $(if ("$global:SI_UpdaterStep" -cmatch '^[a-z][a-z0-9-]{0,21}$') { "$global:SI_UpdaterStep" } else { 'post-roll' }) + (& $unchecked) }
    if ($rc -eq 0 -and -not $gate.Deferred -and $code -and "$($code.Action)" -in 'update', 'current', 'hold') { $global:SI_UpdaterCompleted = $true }
    & $save
    $rc
    } finally {
        # the updater's own move belongs to this run only
        $global:SI_UpdaterSelfMove = $null
        # the install's lock, when this run took it: released -- the pipeline's next wake-up takes the queue on the new build
        if (Get-Command -Name Unregister-SIUpdaterLockBeat -ErrorAction SilentlyContinue) { Unregister-SIUpdaterLockBeat }
        if ($gate.Result -and $gate.Result.LockTaken) {
            $null = if ($s['ExitGate']) { & $s.ExitGate $holder } elseif ($real) { Exit-SIUpdaterRunGate -Store $Store -Holder $holder } else { $null }
            Write-UpdLog 'run gate: the install''s lock is released'
        }
        # a wait mark this run neither renewed nor cleared at the gate (it ended before it got there: no new code, refused,
        # by its own rules): taken away, so the pipeline runner never holds its queue for an update that is not waiting any more. A
        # failure that may pass (KeepWhy) keeps it: the runner asks for the updater once more after the next run has ended
        # #1344: an image check never touches the nightly update's wait mark (it reads and writes no tag)
        if (-not $gate.Deferred -and -not $gate.Cleared -and -not $imgCheck) {
            & $readTag
            if ($gate.Tag -and $gate.KeepWhy) { Write-UpdLog ("the update has waited since {0:yyyy-MM-dd HH:mm}Z and goes on waiting: {1} -- it is tried again after the next pipeline run, or at the next update run" -f $gate.Tag.SinceUtc, $gate.KeepWhy) }
            elseif ($gate.Tag) { & $writeTag ''; Write-UpdLog 'the update''s wait mark is taken away: this update run ended before it reached its install step (see above)' }
        }
        # 3.1.94 (SHARED-METHOD-1 pick 1, IMAGE-NO-VERSION-1 v3): Invardia's shared image-update job caj-si-image-update kept
        # right -- compared in full, the ring this run resolved (IU_STAGE), the version each resource's image was built from (the
        # tags the tool reads). On every way out of this function: nothing new, a code update that waits for a pipeline run, a
        # failed one. Never fails the run (Invoke-SIUpdaterImageUpdateJob never throws).
        try {
            # (in quotes, not [string](...): a run that ended before its version was known has no $runs, and [string] of no output is $null)
            $iuRuns = "$(Get-Variable -Name runs -ValueOnly -ErrorAction SilentlyContinue)"; if (-not $iuRuns.Trim()) { $iuRuns = "$Deployed" }
            $iuClaim = Get-Variable -Name claim -ValueOnly -ErrorAction SilentlyContinue
            # ($null = this run ended before it knew whether the install has its key: no reason is recorded from that)
            $iuKey = if ($iuClaim -and $iuClaim.PSObject.Properties['HasKey']) { [bool]$iuClaim.HasKey } else { $null }
            $iuRing = if ($ringPick) { $ringPick.Ring } else { $null }
            $iuChannel = if ($route -eq 'community') { 'community' } else { 'pro' }
            if ($s['ImageUpdateJob']) { $null = & $s.ImageUpdateJob $iuRing $iuChannel $iuRuns.Trim() $iuKey }
            elseif ($real -and (Get-Command -Name Invoke-SIUpdaterImageUpdateJob -ErrorAction SilentlyContinue)) {
                $null = Invoke-SIUpdaterImageUpdateJob -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -AcrName $AcrName -UpdaterJob $updaterJob `
                            -Ring $iuRing -Channel $iuChannel -Version $iuRuns.Trim() -HasInstallKey $iuKey -Store $Store -Quiet
            }
        } catch { Write-UpdLog ('WARNING: the image update job was not checked ({0}) -- the next update tries again' -f $_.Exception.Message) }
        # #1262 THE POST-ROLL RUN: after an update that moved the updater onto the release's image (the full path or the
        # image-only path), the updater job is started ONCE more with SI_UPDATER_MODE = post-roll -- it waits for this run to
        # end, then runs the post-roll steps in the release's own code (Invoke-SIUpdaterPostRollRun) and starts nothing.
        # Bounded: a post-roll run ends before the manifest is read, and is never started from one.
        if ($gate.SecondPass -and (& $get 'SI_UPDATER_MODE') -ine 'post-roll') {
            $line = if ($s['SecondPass']) { & $s.SecondPass } elseif ($real -and (Get-Command -Name Start-SIUpdaterSecondPass -ErrorAction SilentlyContinue)) { Start-SIUpdaterSecondPass -ResourceGroup $ResourceGroup -SubscriptionId $SubscriptionId -JobName $updaterJob -Mode 'post-roll' } else { '' }
            if ($line) { Write-UpdLog $line }
        }
    }
}
