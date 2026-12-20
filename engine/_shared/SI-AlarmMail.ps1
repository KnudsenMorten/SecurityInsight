#Requires -Version 5.1
<#
    SecurityInsight -- AN ALARM MAIL IS TRUE AT THE MOMENT IT IS SENT (framework MAIL-TRUE-BEFORE-SENT-1, owner 2026-12-19:
    "get the emails right, as it spreads bad vipes that you send emails which after analyzing are wrong").

    The closed list of SecurityInsight's OWN alarm and warning mails -- kind, what it means, where its claim is read from, who
    gets it, what "read again" means, what happens while it stays true, where the count of wrong ones is kept -- is
    config\alarm-mails.locked.json. A test (SIv3-AlarmMailTrue.Tests.ps1) fails on a mail sender that is on no list.

    Every alarm sender asks Invoke-SIAlarmRecheck right before the transport:
      true       the claim still holds at its source           -> sent as built
      not-true   the source no longer shows it                 -> NOT sent; the sender records MailState 'not-true' (the count
                                                                  of alarms that were wrong when they were about to leave)
      unchecked  the fresh read failed (or gave no answer)     -> NOT mailed to a person (rule point 5: missing facts go to the
                                                                  team): the sender records MailState 'not-checked' and the run's
                                                                  report to Invardia carries ONE warning line naming the kind and
                                                                  "could not be checked again" (Get-SIAlarmNotCheckedLine; kept in
                                                                  $global:SI_AlarmNotChecked for the run's report) -- never silent
    Never throws. PS 5.1 safe.
#>

function Get-SIAlarmMailCatalog {
    <# The closed list (config\alarm-mails.locked.json), cached per process. Unreadable: $null (the senders still send). #>
    param([string]$SIRoot)
    if ($script:SIAlarmMailCatalog) { return $script:SIAlarmMailCatalog }
    try {
        $root = if ($SIRoot) { $SIRoot } else { Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
        $p = [System.IO.Path]::Combine($root, 'config', 'alarm-mails.locked.json')
        $script:SIAlarmMailCatalog = Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch { $script:SIAlarmMailCatalog = $null }
    $script:SIAlarmMailCatalog
}

function Test-SIAlarmKindKnown {
    <# PURE over the list. Is -Kind one of SecurityInsight's listed alarm kinds? Unreadable list: $false. #>
    param([Parameter(Mandatory)][string]$Kind)
    $c = Get-SIAlarmMailCatalog
    if (-not $c) { return $false }
    [bool](@($c.kinds | Where-Object { [string]$_.kind -ceq $Kind }).Count)
}

function Get-SIAlarmNotCheckedLine {
    <# PURE. The ONE warning line of the run's report for an alarm whose claim could not be read again: no mail went to a
       person, the team looks. Names the kind; no value, no name. #>
    param([Parameter(Mandatory)][string]$Kind, [string]$Why)
    $w = "$Why".Trim(); if ($w.Length -gt 160) { $w = $w.Substring(0, 157) + '...' }
    'alarm mail {0}: could not be checked again{1} -- not mailed to a person; for the team to look at' -f $Kind, $(if ($w) { ' (' + $w + ')' } else { '' })
}

function Invoke-SIAlarmRecheck {
    <#
        Reads the alarm's claim again at its source right before the mail leaves. -Check: the fresh read, $true = it still
        holds, $false = it no longer holds; anything else, or a throw = it could not be checked. No -Check: the claim was
        measured in this same call, moments before (no stored result is mailed) -- 'true', said so in .Why.
        Returns @{ Kind; Known; State (true | not-true | unchecked); Send; MailState (''|not-true|not-checked); Why; Report }.
        Send is $true ONLY for 'true'. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Kind, [scriptblock]$Check, $FoundUtc, [scriptblock]$Log)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) } }
    $known = $false; try { $known = Test-SIAlarmKindKnown -Kind $Kind } catch { $known = $false }
    if (-not $known) { try { & $Log 'WARN' ("the alarm mail kind '{0}' is on no list (config\alarm-mails.locked.json)" -f $Kind) } catch { } }
    $out = [ordered]@{ Kind = $Kind; Known = $known; State = 'true'; Send = $true; MailState = ''; Why = ''; Report = '' }
    if (-not $Check) { $out.Why = 'measured in this call, moments before the mail'; return [pscustomobject]$out }
    $ans = $null; $err = ''
    try { $ans = & $Check } catch { $err = (([string]$_.Exception.Message) -split "`n")[0].Trim() }
    $v = @($ans) | Select-Object -Last 1
    $why = ''
    if ($v -is [System.Collections.IDictionary] -or ($null -ne $v -and $v.PSObject.Properties['True'])) {
        $why = [string]$(if ($v -is [System.Collections.IDictionary]) { $v['Why'] } else { $v.Why })
        $v = $(if ($v -is [System.Collections.IDictionary]) { $v['True'] } else { $v.True })
    }
    if ($err) { $out.State = 'unchecked'; $out.Why = $err }
    elseif ($v -is [bool] -and $v) { $out.State = 'true'; $out.Why = $(if ($why) { $why } else { 'read again at its source: still true' }) }
    elseif ($v -is [bool]) { $out.State = 'not-true'; $out.Why = $(if ($why) { $why } else { 'read again at its source: no longer true' }) }
    else { $out.State = 'unchecked'; $out.Why = $(if ($why) { $why } else { 'the source gave no answer' }) }
    if ($out.State -eq 'not-true') {
        $out.Send = $false; $out.MailState = 'not-true'
        if ($null -eq $global:SI_AlarmNotTrue) { $global:SI_AlarmNotTrue = @{} }
        $global:SI_AlarmNotTrue[$Kind] = 1 + [int]$global:SI_AlarmNotTrue[$Kind]
        try { & $Log 'INFO' ("{0}: no longer true when read again ({1}) -- not mailed" -f $Kind, $out.Why) } catch { }
    } elseif ($out.State -eq 'unchecked') {
        $out.Send = $false; $out.MailState = 'not-checked'
        $out.Report = Get-SIAlarmNotCheckedLine -Kind $Kind -Why $out.Why
        if (-not ($global:SI_AlarmNotChecked -is [System.Collections.Generic.List[string]])) { $global:SI_AlarmNotChecked = New-Object System.Collections.Generic.List[string] }
        $global:SI_AlarmNotChecked.Add($out.Report)
        try { & $Log 'WARN' $out.Report } catch { }
    }
    [pscustomobject]$out
}

function Add-SIAlarmNotCheckedToRecord {
    <# The guard's report to Invardia carries the not-checked line first in its ActionText (identified reports only: an
       anonymous report carries no text). At most 500 characters. Never throws. #>
    param($Record, [string]$Line, [string]$Mode)
    try {
        if (-not $Record -or -not "$Line".Trim() -or [string]$Mode -eq 'anonymous') { return }
        $old = if ($Record.PSObject.Properties['ActionText']) { [string]$Record.ActionText } else { '' }
        $t = (@($Line, $old) | Where-Object { "$_".Trim() }) -join ' | '
        if ($t.Length -gt 500) { $t = $t.Substring(0, 497) + '...' }
        if ($Record.PSObject.Properties['ActionText']) { $Record.ActionText = $t } else { $Record | Add-Member -NotePropertyName ActionText -NotePropertyValue $t -Force }
    } catch { }
}

function Get-SIAlarmWrongCountSql {
    <# The read of the counter of alarms found no longer true at sending time (MailState 'not-true'), per kind; -NotChecked:
       those that could not be read again ('not-checked'). '' = none. #>
    param([Parameter(Mandatory)][string]$Kind, [switch]$NotChecked)
    $st = if ($NotChecked) { 'not-checked' } else { 'not-true' }
    switch ($Kind) {
        'guard'        { "SELECT COUNT_BIG(*) AS N FROM cfg.GuardEvent WHERE MailState = N'$st' AND ISNULL(Source, N'job') NOT IN (N'web', N'setup');" }
        'guard-web'    { "SELECT COUNT_BIG(*) AS N FROM cfg.GuardEvent WHERE MailState = N'$st' AND Source IN (N'web', N'setup');" }
        'data-quality' { "SELECT COUNT_BIG(*) AS N FROM sidata.DataQualityRun WHERE MailState = N'$st';" }
        default        { '' }
    }
}
