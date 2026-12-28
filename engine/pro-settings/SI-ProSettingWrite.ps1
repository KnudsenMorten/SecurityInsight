#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- THE ONE SETTING WRITER (Set-SIProSetting), its own file since #1270 (2026-11-15).

    The same writer every Pro tool uses (setup\Set-SIProSetting.ps1, Import-SIProSettings.ps1, the identity move) -- kept in
    a file of its own so the updater image can carry it WITHOUT the whole settings layer: the update's control-plane step
    (setup\_shared\SI-ControlPlaneValues.ps1) writes a value from the updater job's SI_UPDATER_SETTINGS through exactly
    this function -- the catalog's type checks, the row and its cfg.ChangeLog entry in ONE transaction. It needs only
    SI-Settings.ps1 (the catalog and Test-SISettingValue, loaded here when missing); a SECRET setting also needs
    Test-SISecretSettingReference (SI-ProSettings.ps1), which the control-plane path never reaches (it refuses secrets).
    engine\pro-settings\SI-ProSettings.ps1 dot-sources this file.
#>

if (-not (Get-Command -Name Test-SISettingValue -ErrorAction SilentlyContinue) -or $null -eq $script:SIJsonPatterns) {
    . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-Settings.ps1'))
}
# #1560 V1-PARITY-1: the v2.2 import check (the updater image carries this file too: container\updater\Dockerfile)
if (-not (Get-Command -Name Test-SIV1ParityWrite -ErrorAction SilentlyContinue) -or $null -eq $script:SIV1ParityWriteSwitches) {
    . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-V1Parity.ps1'))
}
if (-not (Get-Command -Name Invoke-SISqlWriteUnit -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, '..', '_shared', 'SI-SqlRetry.ps1')) }   # a settings write, run again as a whole when the history refuses it

function Resolve-SIControlFailSafe {
    <#
        DATA-SI3-B004: a CONTROL SWITCH stays at its safe value when its stored value cannot be read -- only on a path that goes
        on (the updater's security path). -Setting: the catalog entry; -Read: the read (a script block that returns the value or
        throws). A control entry whose read throws -> its failSafe, with one WARNING line; any other setting -> the error is
        thrown on (the run stops, as the settings layer does when the database cannot be read). Returns @{ Value; FailSafe; Why }.
    #>
    param([Parameter(Mandatory)]$Setting, [Parameter(Mandatory)][scriptblock]$Read)
    try { return [pscustomobject]@{ Value = (& $Read); FailSafe = $false; Why = '' } }
    catch {
        $isControl = $Setting.PSObject.Properties['control'] -and [bool]$Setting.control
        if (-not $isControl) { throw }
        $why = '{0} could not be read ({1}) -- its safe value applies: {2}' -f $Setting.name, $_.Exception.Message, (ConvertTo-SIJsonText $Setting.failSafe)
        Write-Warning $why
        [pscustomobject]@{ Value = $Setting.failSafe; FailSafe = $true; Why = $why }
    }
}

# DATA-SI3-B004: the guard event 'settings.control-changed' to Invardia (shape ACCEPTED by Invardia 2026-12-22) stays OFF the wire
# until Invardia says its side is live -- the audit row settings.control.changed is the record until then. Turning it on is a
# change of this line in a release, never a setting.
$script:SIControlChangedEventSend = $false

function ConvertTo-SIControlEventValue {
    <# PURE. A stored value (JSON text, $null) as the event carries it: ONLY for a bool or enum setting, and only a value of the
       catalog's allowed ones ('true' / 'false' for a bool, one of 'values' for an enum); anything else -- any other type, a
       value off the list, no value, a value longer than 32 characters -- is $null, never free text (Invardia's strict shape:
       a string of at most 32 characters or null; a boolean as the STRING 'true' / 'false'). #>
    param([Parameter(Mandatory)]$Setting, [AllowNull()][string]$Json)
    if ($null -eq $Json) { return $null }
    $type = [string]$Setting.type
    $v = $null; try { $v = ConvertFrom-Json -InputObject $Json -ErrorAction Stop } catch { $v = $Json }
    if ($type -eq 'bool') {
        $t = ("$v").Trim().ToLowerInvariant()
        if ($t -in 'true', '1', 'on', 'yes') { return 'true' }
        if ($t -in 'false', '0', 'off', 'no') { return 'false' }
        return $null
    }
    # Invardia's strict shape: a string of at most 32 characters, else null
    if ($type -eq 'enum') { $s = "$v".Trim(); $hit = @($Setting.values | Where-Object { [string]$_ -ceq $s }); if ($hit.Count -and ([string]$hit[0]).Length -le 32) { return [string]$hit[0] } }
    $null
}

function New-SIControlChangedEvent {
    <#
        PURE. The guard event 'settings.control-changed' in the shape Invardia accepted: guardId, outcome, area, setting, scope,
        action (set | reset), from, to, safeValue (each a catalog value of a bool / enum setting, else null), secondPerson,
        atUtc, auditId. secondPerson is ALWAYS false: a control switch needs no second approval (owner 2026-12-22: "there
        should be no second approval"); the field stays because it is in Invardia's agreed shape. No person's name: who
        changed it stays in the install's audit row (auditId).
    #>
    param([Parameter(Mandatory)]$Setting, [Parameter(Mandatory)][string]$Scope, [ValidateSet('Set', 'Reset')][string]$Action = 'Set',
          [AllowNull()][string]$OldJson, [AllowNull()][string]$NewJson, [datetime]$At = [datetime]::UtcNow, $AuditId = $null)
    $safe = if ($Setting.PSObject.Properties['failSafe']) { ConvertTo-SIJsonText $Setting.failSafe } else { $null }
    [ordered]@{
        guardId = 'settings.control-changed'; outcome = 'warning'; area = 'settings'
        setting = [string]$Setting.name; scope = $Scope; action = $Action.ToLowerInvariant()
        from = (ConvertTo-SIControlEventValue -Setting $Setting -Json $OldJson)
        to = $(if ($Action -eq 'Reset') { $null } else { ConvertTo-SIControlEventValue -Setting $Setting -Json $NewJson })
        safeValue = (ConvertTo-SIControlEventValue -Setting $Setting -Json $safe)
        secondPerson = $false
        atUtc = $At.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        auditId = $AuditId
    }
}

function Test-SIControlChangedEventSendOn { <# The send switch (see $script:SIControlChangedEventSend): off until Invardia's side is live. #> [bool]$script:SIControlChangedEventSend }

function Send-SIControlChangedAlert {
    <#
        DATA-SI3-B004: the alert of a changed CONTROL SWITCH, LOCAL ONLY. Its durable record is the audit row
        settings.control.changed that cfg.SettingSet writes in the change's own transaction (Operations > Audit trail lists
        it, with who changed it and the value before and after); this adds the one line in the caller's log.
        Nothing is sent to Invardia: the alert's wire shape is not agreed yet (closed contract) -- it goes on the wire only
        once Invardia has it. Returns the line. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Scope, [string]$Action = 'Set',
          [AllowNull()][string]$OldValue, [AllowNull()][string]$NewValue, [string]$ChangedBy = '', [string]$ApprovedBy = '')
    try {
        $line = 'ALERT: control switch {0} ({1}) {2}: {3} -> {4}; changed by {5}{6} (audit trail: settings.control.changed)' -f $Name, $Scope,
            $(if ($Action -eq 'Reset') { 'reset' } else { 'changed' }), $(if ($null -ne $OldValue) { $OldValue } else { '(not set)' }),
            $(if ($null -ne $NewValue) { $NewValue } else { '(default)' }), $ChangedBy, $(if ($ApprovedBy) { ', approved by ' + $ApprovedBy } else { '' })
        Write-Warning $line
        $line
    } catch { $null }
}
function Set-SIProSetting {
    <#
        Write one setting: Set (a value, or for a secret a Key Vault secret name) or Reset (remove the row), with its
        cfg.ChangeLog entry in the SAME transaction. Validated first by the same rules the reader applies.
        #1560 V1-PARITY-1: switching a tagging write switch ON (from not on, at that scope) while the v2.2 import check is
        open and not confirmed is REFUSED unless -ParityConfirm repeats the open differences' exact words; the confirmation is
        then recorded in the same transaction, and the record is read again there (a change in between writes nothing).
        DATA-SI3-B004: the write goes through cfg.SettingSet, the one writer of cfg.Setting (the row, its change-log row, the
        journal's reason / optional approver). A CONTROL SWITCH (catalog control / failSafe) is applied at once, by one
        person -- no second approval (owner 2026-12-22); its change is an audit row (settings.control.changed, written by the
        procedure) and raises an alert (Send-SIControlChangedAlert). -ApprovedBy is optional and only recorded. -PassThru: returns the procedure's row
        (Outcome Saved | Same | Kept | Stale, Version, StoredRow, StoredValueJson, OldValue, Control); without it nothing is returned.
        -IfAbsent (DATA-SI3-B004, the settings move): written ONLY when no row is there at that scope -- a row that is there is
        never changed (Outcome Kept), decided under the procedure's own lock.
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][object[]]$Catalog, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][string]$Scope, [ValidateSet('Set', 'Reset')][string]$Action = 'Set', $Value, [string]$KeyVaultSecretName,
          [Parameter(Mandatory)][string]$ChangedBy, [string]$Reason = '', [string]$ParityConfirm = '', [string]$ApprovedBy = '', [switch]$PassThru, [switch]$IfAbsent)
    $s = $Catalog | Where-Object { $_.name -eq $Name } | Select-Object -First 1
    if (-not $s) { throw "'$Name' is not a known setting" }
    if ($Scope -ne 'solution' -and $Scope -notmatch '^engine:[a-z0-9\-]+$') { throw "'$Scope' is not a valid scope" }
    $json = $null; $kv = $null
    if ($Action -eq 'Set') {
        if ($s.secret) {
            if (-not $KeyVaultSecretName) { throw "$Name is a secret: give its Key Vault secret name, never the value" }
            # the same rule the engine reads with: a secret setting names its own Key Vault secret
            $ownWhy = Test-SISecretSettingReference -Setting $Name -SecretName $KeyVaultSecretName
            if ($ownWhy) { throw "${Name}: $ownWhy" }
            $kv = $KeyVaultSecretName
        }
        else {
            $why = Test-SISettingValue -Setting $s -Value $Value
            if ($why) { throw "$Name $why" }
            $json = ConvertTo-SIJsonText $Value
        }
    }
    $parity = $null
    if ($Action -eq 'Set' -and (Get-SIV1ParityWriteSwitches) -contains $s.name -and (Test-SIV1ParityValueOn $Value)) {
        $now = $null
        try { $now = [string](@(& $Store.Invoke "IF OBJECT_ID(N'cfg.Setting') IS NOT NULL SELECT ValueJson FROM cfg.Setting WHERE Name = @Name AND Scope = @Scope;" ([ordered]@{ Name = [string]$s.name; Scope = $Scope }) 'reader' | ForEach-Object { $_ }) | Select-Object -First 1 | ForEach-Object { $_.ValueJson }) }
        catch { throw ("{0}: not switched on -- its value now could not be read ({1})" -f $Name, $_.Exception.Message) }
        # already on at that scope: no confirmation -- but while the check holds, "already on" is checked again under lock in the write
        $parity = Test-SIV1ParityWrite -Invoke $Store.Invoke -TurnsOn $true -Confirm $ParityConfirm -By $ChangedBy -WasOn (Test-SIV1ParityValueOn $now)
        if ($parity.Refusal) { throw ("{0} ({1}): {2}" -f $Name, $Scope, $parity.Refusal) }
    }
    $sql = @'
SET XACT_ABORT ON;
BEGIN TRAN;
<PARITY-GUARD>
EXEC cfg.SettingSet @Name = @Name, @Scope = @Scope, @Action = @Action, @ValueJson = @ValueJson, @KvName = @Kv,
     @ChangedBy = @By, @Reason = @Reason, @ApprovedBy = @ApprovedBy, @IfAbsent = @IfAbsent;
COMMIT;
'@
    # the guard goes INTO the transaction only for a write that switches a tagging write switch on against a record (every
    # other write is the statement as before)
    $gp = Get-SIV1ParityGuardParams -Check $parity -By $ChangedBy
    $sql = $sql.Replace('<PARITY-GUARD>', $(if ($gp.ParityGuard -eq 1) { Get-SIV1ParityGuardSql -WasOnSql (Get-SIV1ParitySettingWasOnSql) } else { '' }))
    $p = [ordered]@{ Name = $Name; Scope = $Scope; Action = $Action; ValueJson = $json; Kv = $kv; By = $ChangedBy; Reason = $Reason
                     ApprovedBy = $(if ($ApprovedBy.Trim()) { $ApprovedBy.Trim() } else { $null }); IfAbsent = $(if ($IfAbsent) { 1 } else { 0 }) }
    if ($gp.ParityGuard -eq 1) { foreach ($e in $gp.GetEnumerator()) { $p[$e.Key] = $e.Value } }
    $row = @(Invoke-SISqlWriteUnit -Invoke $Store.Invoke -Sql $sql -Params $p -Mode reader | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    $outcome = if ($row) { [string]$(if ($row -is [System.Collections.IDictionary]) { $row['Outcome'] } else { $row.Outcome }) } else { '' }
    $isControl = $s.PSObject.Properties['control'] -and [bool]$s.control
    if ($isControl -and $outcome -eq 'Saved') {
        $old = if ($row -is [System.Collections.IDictionary]) { $row['OldValue'] } else { $row.OldValue }
        $null = Send-SIControlChangedAlert -Name $Name -Scope $Scope -Action $Action -OldValue $(if ($null -ne $old -and $old -isnot [DBNull]) { [string]$old } else { $null }) `
            -NewValue $(if ($kv) { 'keyvault:' + $kv } else { $json }) -ChangedBy $ChangedBy -ApprovedBy $ApprovedBy
    }
    if ($PassThru) { $row }
}
