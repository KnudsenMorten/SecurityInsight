<#
.SYNOPSIS
    SecurityInsight Pro: sets ONE resource's size at ONE install through the Invardia Support app -- a job's or app's CPU /
    memory, a database's tier, or the web app's 24 x 7 / on-demand choice -- and PINS it so the updater keeps it (#1509 /
    #1510, framework SIZING-1; owner 2026-11-29: "sizing / SQL-tier changes must be supported BOTH through the updater AND
    through the Support app").

.DESCRIPTION
    Run inside the environment's Support session (. Connect-InvardiaSupport.ps1 -Environment <handle> -Reason ...). Every
    Azure call goes through Invardia's recorded seam (setup\_shared\SI-SupportCutover.ps1 New-SICutoverSeams: Invoke-SISupportHttp
    over Invoke-InvardiaSupportArm); the install's record goes through Invardia's audited Invoke-InvardiaSupportSql. Without a
    Support session the script refuses. No right is new: Setup level (the resources' write) is what it needs (RIGHTS-1).

    PLAN BY DEFAULT: prints what it would change. -Apply makes it:
      * a JOB or APP (-Name caj-si-* / ca-si-*, -Cpu, -Memory): ONE ARM PATCH per resource -- its whole template with the new
        CPU / memory (setup\_shared\SI-JobSizing.ps1 New-SIJobSizePatchBody / New-SIWebAppSizePatchBody, the same writes the
        updater makes) AND all its tags plus invardia-sizing-override = 'Cpu:<c>+Memory:<m>Gi' -- then READ BACK every 10 s for
        up to 15 minutes (size and tag). The updater then never changes that size, also below the product's (framework
        SIZING-1; only an out-of-memory auto-raise moves it, and rewrites the tag).
      * the WEB APP's 24 x 7 choice (-WebAppAlwaysOn true | false, WEBAPP-ONDEMAND-1): its minimum replicas (1 / 0, an HTTP scale
        rule for on demand) and the tag invardia-webapp-alwayson, in the same one PATCH. The setting WebAppAlwaysOn, when
        set on the Settings page, still wins at the next update -- the script says so when it is set.
      * a DATABASE (-Name sqldb-si-*, -Tier S0..S12): ONE online sku PATCH (setup\_shared\SI-SqlTier.ps1's body) with all its tags
        plus invardia-sql-tier-pin = '<tier>', read back. The Pro database never below S1; never Basic.
      * -Unpin: the override / pin tag (and, for the web app, invardia-webapp-alwayson) REMOVED in one PATCH of the tags, read
        back; the next update returns the resource to the product's rule.
    Each change is kept in the install: cfg.InstallState 'SizingSupport' (what, when, by whom -- a short line) and a local
    record file. A size that cannot be read is never written over; a value outside what Container Apps / Azure SQL take is
    refused before anything is sent.

.EXAMPLE
    . C:\claude-sessions\Invardia\tools\Connect-InvardiaSupport.ps1 -Environment <handle> -Reason 'SI sizing'
    .\setup\Set-SISizing.ps1 -ResourceGroup <rg> -Name sqldb-si-pro -Tier S2            # the plan
    .\setup\Set-SISizing.ps1 -ResourceGroup <rg> -Name sqldb-si-pro -Tier S2 -Apply     # set + pin + read back
    .\setup\Set-SISizing.ps1 -ResourceGroup <rg> -Name caj-si-identity -Cpu 2 -Memory 4 -Apply
    .\setup\Set-SISizing.ps1 -ResourceGroup <rg> -Name ca-si-management -WebAppAlwaysOn false -Apply
    .\setup\Set-SISizing.ps1 -ResourceGroup <rg> -Name caj-si-identity -Unpin -Apply

.LINK
    https://invardia.com/docs/si/scripts/Set-SISizing/
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory)][string]$ResourceGroup,
    [string]$SubscriptionId,
    # the resource: a job (caj-si-*), an app (ca-si-*) or a database (sqldb-si-*)
    [Parameter(Mandatory)][string]$Name,
    [double]$Cpu = 0,
    [double]$Memory = 0,
    [string]$Tier = '',
    [ValidateSet('', 'true', 'false')][string]$WebAppAlwaysOn = '',
    [switch]$Unpin,
    [switch]$Apply,
    [string]$Environment = '',
    [string]$Reason = 'SI sizing',
    [string]$RecordDirectory = '',
    [int]$ReadBackSeconds = 900,
    [int]$PollSeconds = 10,
    # TEST SEAMS (setup\_shared\SI-SupportCutover.ps1)
    [scriptblock]$Arm, [scriptblock]$Sql,
    [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s },
    [switch]$PassThru
)
#Requires -Version 5.1   # after the help and the param block: before the help, it hides the help from Get-Help
# framework section 12.7 / 12.10 (SCRIPT-DOC-1): the documentation link first, a transcript of the run, -WhatIf writes nothing
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-ScriptRun.ps1'))
$siRun = Start-SIScriptRun -Script 'Set-SISizing' -Quiet:([bool]$Arm)
if ($WhatIfPreference) { $Apply = [switch]$false }   # -WhatIf = the plan: nothing is changed
try {
$ErrorActionPreference = 'Stop'
$siRoot = Split-Path -Parent $PSScriptRoot
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SupportCutover.ps1'))
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-JobSizing.ps1'))
. ([IO.Path]::Combine($PSScriptRoot, '_shared', 'SI-SqlTier.ps1'))

$cfg = Get-SISizingConfig
$inv = [Globalization.CultureInfo]::InvariantCulture
$n = $Name.Trim().ToLowerInvariant()
$kind = if ($n -like 'caj-si-*') { 'job' } elseif ($n -like 'ca-si-*') { 'app' } elseif ($n -like 'sqldb-si-*') { 'sql' } else { throw ("Refused: '{0}' is not a SecurityInsight job (caj-si-*), app (ca-si-*) or database (sqldb-si-*). Nothing was changed." -f $Name) }
# THE VALUES, checked before anything is sent (a malformed value is never half-applied)
if (-not $Unpin) {
    if ($kind -eq 'sql') {
        if ($Cpu -or $Memory -or $WebAppAlwaysOn) { throw 'Refused: a database takes -Tier only. Nothing was changed.' }
        $sku = Get-SISqlServiceObjectiveSku -Name $Tier
        if (-not $sku -or $sku.Tier -ne 'Standard') { throw ("Refused: -Tier '{0}' is not a Standard tier (S0, S1, S2, S3, S4, S6, S7, S9, S12). Nothing was changed." -f $Tier) }
        if ($n -ne 'sqldb-si-identity' -and $sku.Capacity -lt 20) { throw 'Refused: the Pro database is never below S1. Nothing was changed.' }
        $Tier = $sku.Name
    } else {
        if ($Tier) { throw 'Refused: -Tier is for a database. Nothing was changed.' }
        if ($WebAppAlwaysOn -and $kind -ne 'app') { throw 'Refused: -WebAppAlwaysOn is for the web app. Nothing was changed.' }
        if (-not $Cpu -and -not $Memory -and -not $WebAppAlwaysOn) { throw 'Refused: give -Cpu and -Memory (or -WebAppAlwaysOn for the web app), or -Unpin. Nothing was changed.' }
        if ($Cpu -or $Memory) {
            $ov = ConvertFrom-SISizingOverride -Value (Format-SISizingOverride -Cpu $Cpu -MemGi $Memory)
            if (-not $ov -or -not $ov.Ok) { throw ('Refused: {0} -- CPU 0.25 to 4 in steps of 0.25, memory 0.5 to 8 GiB in steps of 0.5. Nothing was changed.' -f $(if ($ov) { $ov.Note } else { 'no size' })) }
        }
    }
}

$seams = New-SICutoverSeams -Arm $Arm -Sql $Sql -Graph { param($Method, $Uri, $Body) throw 'Graph is not used by this script' } -Reason $Reason
$sess = $null; if (Get-Command -Name Get-SISupportSession -ErrorAction SilentlyContinue) { try { $sess = Get-SISupportSession } catch { $sess = $null } }
if (-not $Environment) { $Environment = if ($sess -and [string]$sess.Environment) { [string]$sess.Environment } else { '' } }
if (-not $SubscriptionId) { $SubscriptionId = if ($sess) { [string]$sess.SubscriptionId } else { '' } }
if (-not $SubscriptionId) { throw 'Give -SubscriptionId: the Support session names no subscription.' }
if (-not $RecordDirectory) { $RecordDirectory = [IO.Path]::Combine([Environment]::GetFolderPath('CommonApplicationData'), 'si', 'logs', 'sizing') }
# the REST seam the shared size functions take, over the recorded ARM seam
$A = $seams.Arm
$rest = {
    param($Method, $Uri, $Body, $Resource, $Headers)
    try {
        $o = & $A $Method $Uri $Body
        if ($null -eq $o -and $Method -eq 'GET') { return [pscustomobject]@{ Status = 404; Body = '' } }
        [pscustomobject]@{ Status = 200; Body = $(if ($null -ne $o) { ConvertTo-Json -InputObject $o -Depth 60 -Compress } else { '' }) }
    } catch { [pscustomobject]@{ Status = 400; Body = $_.Exception.Message } }
}.GetNewClosure()
$shape = Get-SIInstallShape -Arm $A -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup
$who = if ($Environment) { " ($Environment)" } else { '' }

# ---------------------------------------------------------------------------------------------------- THE RESOURCE
$rgPath = '/subscriptions/{0}/resourceGroups/{1}/providers' -f $SubscriptionId, $ResourceGroup
$path = ''
if ($kind -eq 'job') { $path = '{0}/Microsoft.App/jobs/{1}?api-version={2}' -f $rgPath, $n, $script:SIJobSizePatchApi }
elseif ($kind -eq 'app') { $path = '{0}/Microsoft.App/containerApps/{1}?api-version={2}' -f $rgPath, $n, $script:SIWebAppArmApi }
else {
    $srvId = [string]$shape.SqlServerId
    if (-not $srvId) { throw ('Refused: the install''s SQL server could not be found from its jobs{0}. Nothing was changed.' -f $who) }
    $path = '{0}/databases/{1}?api-version={2}' -f $srvId, $n, $script:SISqlTierArmApi
}
$res = & $A 'GET' $path $null
if (-not $res) { throw ('Refused: {0} is not in resource group {1}{2}. Nothing was changed.' -f $Name, $ResourceGroup, $who) }
$tags = [ordered]@{}
if ($res.PSObject.Properties['tags'] -and $res.tags) { foreach ($p in @($res.tags.PSObject.Properties)) { $tags[$p.Name] = [string]$p.Value } }
$tagKey = if ($kind -eq 'sql') { $cfg.PinTag } else { $cfg.OverrideTag }
$before = if ($kind -eq 'sql') { [string]$res.properties.currentServiceObjectiveName } else {
    $c0 = @($res.properties.template.containers | Where-Object { $_ })[0]
    if (-not $c0 -or -not $c0.resources -or -not "$($c0.resources.cpu)".Trim() -or -not "$($c0.resources.memory)".Trim()) { throw ('Refused: the size of {0} could not be read -- nothing is written over a size that is not known.' -f $Name) }
    '{0} CPU / {1}' -f $c0.resources.cpu, $c0.resources.memory }
Write-Host ("SecurityInsight sizing{0} -- {1} {2} in {3}: now {4}; tag {5} = '{6}'" -f $who, $kind, $Name, $ResourceGroup, $before, $tagKey, $(if ($tags.Contains($tagKey)) { $tags[$tagKey] } else { '' }))

# ---------------------------------------------------------------------------------------------------- THE CHANGE (one PATCH)
$body = $null; $what = ''; $check = $null
if ($Unpin) {
    $drop = @($tagKey); if ($kind -eq 'app') { $drop += $script:SIWebAppAlwaysOnTag }
    foreach ($d in $drop) { if ($tags.Contains($d)) { $tags.Remove($d) } }
    $body = [ordered]@{ tags = $tags }
    $what = 'remove the tags {0} -- the next update returns {1} to the product''s rule' -f ($drop -join ' / '), $Name
    $check = { param($o) -not ([string](Get-SISizingTag -Resource $o -Name $tagKey)) }
} elseif ($kind -eq 'sql') {
    $tags[$tagKey] = $Tier
    $body = [ordered]@{ sku = [ordered]@{ name = $Tier; tier = 'Standard' }; tags = $tags }
    $what = 'set {0} to {1} and pin it ({2} = {1}) -- an online change, no data loss' -f $Name, $Tier, $tagKey
    $check = { param($o) ([string]$o.properties.currentServiceObjectiveName -eq $Tier) -and ([string](Get-SISizingTag -Resource $o -Name $tagKey) -eq $Tier) }
} else {
    $mem = ('{0}Gi' -f $Memory.ToString('0.#', $inv))
    $json = $null
    if ($kind -eq 'job') {
        if (-not ($Cpu -and $Memory)) { throw 'Refused: a job takes -Cpu and -Memory. Nothing was changed.' }
        $json = New-SIJobSizePatchBody -Job $res -Cpu ($Cpu.ToString('0.0#', $inv)) -Memory $mem
    } else {
        $mr = if ($WebAppAlwaysOn) { if ($WebAppAlwaysOn -eq 'true') { 1 } else { 0 } } else { -1 }
        $c0 = @($res.properties.template.containers | Where-Object { $_ })[0]
        $useCpu = if ($Cpu) { $Cpu } else { [double]::Parse([string]$c0.resources.cpu, $inv) }
        $useMem = if ($Memory) { $Memory } else { ConvertTo-SIJobMemoryGi ([string]$c0.resources.memory) }
        $json = if ($mr -ge 0) { New-SIWebAppSizePatchBody -App $res -Cpu $useCpu -MemoryGi $useMem -CustomerSet -MinReplicas $mr } else { New-SIWebAppSizePatchBody -App $res -Cpu $useCpu -MemoryGi $useMem -CustomerSet -NoMinReplicas }
        if (-not $json) { $json = ConvertTo-Json -InputObject ([ordered]@{ properties = [ordered]@{ template = $res.properties.template } }) -Depth 60 -Compress }
        if ($WebAppAlwaysOn) { $tags[$script:SIWebAppAlwaysOnTag] = $WebAppAlwaysOn }
    }
    if ($Cpu -and $Memory) { $tags[$tagKey] = Format-SISizingOverride -Cpu $Cpu -MemGi $Memory }
    $o = $json | ConvertFrom-Json
    $o | Add-Member -NotePropertyName tags -NotePropertyValue ([pscustomobject]$tags) -Force
    $body = $o
    $what = 'set {0} to {1}{2}' -f $Name, $(if ($Cpu -and $Memory) { ('{0} CPU / {1} and pin it ({2} = {3})' -f $Cpu.ToString('0.0#', $inv), $mem, $tagKey, $tags[$tagKey]) } else { 'its current size' }), $(if ($WebAppAlwaysOn) { ('; 24 x 7 = {0} ({1})' -f $WebAppAlwaysOn, $script:SIWebAppAlwaysOnTag) } else { '' })
    $check = {
        param($o)
        $c = @($o.properties.template.containers | Where-Object { $_ })[0]
        $ok = $true
        if ($Cpu -and $Memory) { $ok = $ok -and ([double]$c.resources.cpu -eq $Cpu) -and ((ConvertTo-SIJobMemoryGi ([string]$c.resources.memory)) -eq $Memory) -and ([string](Get-SISizingTag -Resource $o -Name $tagKey) -eq $tags[$tagKey]) }
        if ($WebAppAlwaysOn) { $m = 0; try { if ($null -ne $o.properties.template.scale.minReplicas) { $m = [int]$o.properties.template.scale.minReplicas } } catch { }; $ok = $ok -and ($m -eq $(if ($WebAppAlwaysOn -eq 'true') { 1 } else { 0 })) }
        $ok
    }
}
Write-Host ('  would: {0}' -f $what)
if ($kind -eq 'app' -and $WebAppAlwaysOn -and $shape.SqlFqdn) { Write-Host '  note: a WebAppAlwaysOn set on the Settings page wins at the next update -- clear it there if this choice must stay.' }
if (-not $Apply) { Write-Host '  plan only -- re-run with -Apply'; if ($PassThru) { return [pscustomobject]@{ Applied = $false; What = $what } }; return }

$null = & $A 'PATCH' $path $body
# READ BACK every -PollSeconds for up to -ReadBackSeconds
$ok = $false; $t0 = [datetime]::UtcNow; $last = $null
do {
    $last = & $A 'GET' $path $null
    if ($last -and [string]$last.properties.provisioningState -in @('', 'Succeeded') -and (& $check $last)) { $ok = $true; break }
    & $Sleep $PollSeconds
} while (([datetime]::UtcNow - $t0).TotalSeconds -lt $ReadBackSeconds)
$line = '{0}: {1} -- {2}' -f $(if ($ok) { 'done, read back' } else { 'WARNING: sent, NOT read back' }), $what, ('by {0} at {1}' -f $(if ($sess -and $sess.PSObject.Properties['Operator']) { [string]$sess.Operator } else { 'Invardia support' }), [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv))
Write-Host ('  ' + $line)
# THE RECORD: the local file and a short line in the install (cfg.InstallState 'SizingSupport')
$rec = New-SICutoverRecord -Script 'Set-SISizing' -Environment $Environment -Shape $shape
$rec['applied'] = @($what); $rec['before'] = [ordered]@{ resource = $Name; kind = $kind; size = $before }
# WEBAPP-ONDEMAND-1 v3 point 9: the web app's 24 x 7 tag value this script wrote, and when -- the heartbeat reports the choice's
# source as 'support' only while the app's live tag still holds exactly this value (engine\_shared\SI-HeartbeatFields.ps1)
if ($kind -eq 'app' -and $WebAppAlwaysOn -and -not $Unpin) { $rec['webAppAlwaysOn'] = [ordered]@{ value = $WebAppAlwaysOn; atUtc = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', $inv) } }
$kept = Save-SICutoverRecord -Record $rec -Path (Get-SICutoverRecordPath -Directory $RecordDirectory -Script 'Set-SISizing' -Environment $Environment) -Sql $seams.Sql -StateName 'SizingSupport'
Write-Host ('  record: {0} {1}' -f $kept.Path, $kept.InstallLine)
if (-not $ok) { Write-Warning ('{0} did not read back within {1} s -- look at it in the portal; run the script again to check' -f $Name, $ReadBackSeconds) }
if ($PassThru) { [pscustomobject]@{ Applied = $true; ReadBack = $ok; What = $what; Line = $line } }
} finally { Stop-SIScriptRun -Run $siRun }
