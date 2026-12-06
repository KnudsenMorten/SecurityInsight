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

if (-not (Get-Command -Name Test-SISettingValue -ErrorAction SilentlyContinue)) {
    . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-Settings.ps1'))
}
# #1560 V1-PARITY-1: the v2.2 import check (the updater image carries this file too: container\updater\Dockerfile)
if (-not (Get-Command -Name Test-SIV1ParityWrite -ErrorAction SilentlyContinue)) {
    . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-V1Parity.ps1'))
}
function Set-SIProSetting {
    <#
        Write one setting: Set (a value, or for a secret a Key Vault secret name) or Reset (remove the row), with its
        cfg.ChangeLog entry in the SAME transaction. Validated first by the same rules the reader applies.
        #1560 V1-PARITY-1: switching a tagging write switch ON (from not on, at that scope) while the v2.2 import check is
        open and not confirmed is REFUSED unless -ParityConfirm repeats the open differences' exact words; the confirmation is
        then recorded in the same transaction, and the record is read again there (a change in between writes nothing).
    #>
    param([Parameter(Mandatory)]$Store, [Parameter(Mandatory)][object[]]$Catalog, [Parameter(Mandatory)][string]$Name,
          [Parameter(Mandatory)][string]$Scope, [ValidateSet('Set', 'Reset')][string]$Action = 'Set', $Value, [string]$KeyVaultSecretName,
          [Parameter(Mandatory)][string]$ChangedBy, [string]$Reason = '', [string]$ParityConfirm = '')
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
DECLARE @old nvarchar(max) = (SELECT COALESCE(ValueJson, 'keyvault:' + KeyVaultSecretName) FROM cfg.Setting WHERE Name = @Name AND Scope = @Scope);
IF @Action = 'Reset'
    DELETE FROM cfg.Setting WHERE Name = @Name AND Scope = @Scope;
ELSE IF EXISTS (SELECT 1 FROM cfg.Setting WHERE Name = @Name AND Scope = @Scope)
    UPDATE cfg.Setting SET ValueJson = @ValueJson, KeyVaultSecretName = @Kv, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = @Name AND Scope = @Scope;
ELSE
    INSERT cfg.Setting (Name, Scope, ValueJson, KeyVaultSecretName, UpdatedBy) VALUES (@Name, @Scope, @ValueJson, @Kv, @By);
INSERT cfg.ChangeLog (Name, Scope, Action, OldValue, NewValue, ChangedBy, Reason)
VALUES (@Name, @Scope, @Action, @old, COALESCE(@ValueJson, 'keyvault:' + @Kv), @By, @Reason);
COMMIT;
'@
    # the guard goes INTO the transaction only for a write that switches a tagging write switch on against a record (every
    # other write is the statement as before)
    $gp = Get-SIV1ParityGuardParams -Check $parity -By $ChangedBy
    $sql = $sql.Replace('<PARITY-GUARD>', $(if ($gp.ParityGuard -eq 1) { Get-SIV1ParityGuardSql -WasOnSql (Get-SIV1ParitySettingWasOnSql) } else { '' }))
    $p = [ordered]@{ Name = $Name; Scope = $Scope; Action = $Action; ValueJson = $json; Kv = $kv; By = $ChangedBy; Reason = $Reason }
    if ($gp.ParityGuard -eq 1) { foreach ($e in $gp.GetEnumerator()) { $p[$e.Key] = $e.Value } }
    & $Store.Invoke $sql $p 'nonquery'
}
