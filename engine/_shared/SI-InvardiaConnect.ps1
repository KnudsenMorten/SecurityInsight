#Requires -Version 5.1
<#
    SecurityInsight -- "CONNECT THIS INSTALL TO INVARDIA" (framework PRO-COMMUNITY-SAME, owner 2026-11-11: opt-in for the
    Community edition). ONE setting, read in ONE place: SI_Invardia_Connect.

    A Community install sends NOTHING that identifies its tenant or its install -- no status report (not even the anonymous
    one: it carries the install's own id), no licence request, no install key claim, no "Update now" poll keyed to the
    install, no failure report -- unless its user said yes to "Connect this install to Invardia: health reports + updates
    on request". A Pro install is connected (its licence is the agreement), as before.

      DATA-SI3-030 (framework DATA-IN-SQL-1, Invardia's ruling 2026-12-22): consent is a SETTING in the database only --
      never the job's environment, never a file.
      1. a Pro install (the edition the caller knows: pro / trial) is ALWAYS connected -- its licence is the agreement;
      2. a Community install: the setting SI_Invardia_Connect ($global:SI_Invardia_Connect from the settings layer, or
         -Value from a caller that read the database itself) -- on / true / yes / 1 = connected; off / false / no / 0 = not;
      3. not set, or not readable: NOT connected (privacy) -- except an install with no recorded edition yet that holds an
         Invardia install key (it was connected when the key was given; the design's 'until a row exists' rule).

    Every call that carries a tenant id or an install id asks Test-SIInvardiaConnect first. A call that carries neither --
    the anonymous read of the signed release manifest for a ring -- needs no yes. PURE; never throws.
#>

function Get-SIInvardiaConnectSetting {
    <# PURE. The setting's value when it is set: $true / $false; $null when it is not set (or not a yes / no word).
       -EnvValue: accepted for older callers, never read (DATA-SI3-030). #>
    param([AllowNull()]$Value = $global:SI_Invardia_Connect, [AllowNull()][AllowEmptyString()][string]$EnvValue = '')
    foreach ($v in @($Value)) {
        if ($null -eq $v) { continue }
        if ($v -is [bool]) { return $v }
        $s = ([string]$v).Trim().Trim('$').ToLowerInvariant()
        if (-not $s) { continue }
        if ($s -in @('on', 'true', 'yes', '1', 'connected')) { return $true }
        if ($s -in @('off', 'false', 'no', '0', 'disconnected')) { return $false }
    }
    $null
}

function Test-SIInvardiaConnect {
    <# PURE. Is this install connected to Invardia (may a call carry its tenant id or install id)? See the header.
       -Recorded: the install's recorded edition ('pro' | 'community' | '' = no record yet; default: the seam
       Get-SIRecordedEdition when loaded). -EnvValue: accepted for older callers, never read. #>
    param([AllowEmptyString()][string]$Edition = '', [bool]$HasInstallKey = $false,
          [AllowNull()]$Value = $global:SI_Invardia_Connect, [AllowNull()][AllowEmptyString()][string]$EnvValue = '',
          [AllowNull()][AllowEmptyString()][string]$Recorded = $(if (Get-Command -Name Get-SIRecordedEdition -ErrorAction SilentlyContinue) { [string](Get-SIRecordedEdition).Edition } else { '' }))
    if ("$Edition".Trim().ToLowerInvariant() -in @('pro', 'trial')) { return $true }
    $set = Get-SIInvardiaConnectSetting -Value $Value
    if ($null -ne $set) { return [bool]$set }
    # not set: not connected -- unless nothing is recorded yet and the install holds an install key (connected when it was given)
    [bool]($HasInstallKey -and -not "$Recorded".Trim())
}

function Get-SIInvardiaConnectSkipText {
    <# PURE. The one line a call that was not made says. #>
    param([string]$What = 'nothing')
    ('not connected to Invardia (SI_Invardia_Connect): {0} is sent -- a Community install sends nothing that identifies it until "Connect this install to Invardia" is answered yes' -f $What)
}
