#Requires -Version 5.1
<#
    V1-PARITY-1 (framework §12.4b, owner 2026-12-04: "it should not write anything, as all users have been tagged
    with v1 today"; SI #1560): a v2.2 -> Pro import (setup\Import-SIProSettings.ps1) never leaves a tenant write ON.
      * the tagging write switches SI_AssetTagging_Enabled / SI_AssetTagging_Apply / SI_Pro_AssetTagging_Apply are written
        OFF (false) whatever the imported files said, at EVERY scope where they are on (the files' and the database's);
      * a ServiceNow close-loop connector is imported DISARMED (mode whatif, create off, close off) -- SecurityInsight's own
        SQL record of the vulnerabilities (#865) is not a tenant write and is left as it is;
      * the parity record cfg.InstallState 'V1Parity' says "not-checked": no Preview has compared the tags with what v2.2
        wrote yet. That is OPEN differences (never silently 0).
    While the record is OPEN and NOT CONFIRMED (cfg.InstallState 'V1ParityConfirmed' names THIS record, written when an admin
    confirmed the open differences where a write is switched on):
      * every writer refuses to switch a tenant write on without the confirmation that names the differences -- the web
        app's writers (SI.Management.Web.Settings.V1Parity), Set-SIProSetting, Set-SIConnector, an undo / restore;
      * AT RUN TIME the asset tagging job and the close-loop connectors write NOTHING to the tenant, whatever a setting
        says (Resolve-SIV1ParityHold): the run goes on read-only, said in one line.
    The per-kind comparison itself (the engine Preview against the live tags) is the next part.
    PURE functions + statements; PS 5.1 safe. The C# twin: pro-management\src\SI.Management.Web\Settings\V1Parity.cs
    (Words / IsOpen / Armed / the confirmation text are kept equal; tests\pester\SIv3-V1Parity.Tests.ps1 compares them).
#>

# (3.1.116) read through functions, never $script:X: PowerShell resolves $script: at RUN time, in the script that CALLS the
# function. Every engine in a container runs under container\Start-SIInContainer.ps1, which loaded this file (through the settings
# layer) already: the engine's own load is skipped, so the switch list was EMPTY there (the check of a setting write asked
# nothing) and the pause before the second read of the check was missing (one short database error = a read-only run).
$script:SIV1ParitySleep = $null   # tests set it: { param($s) } instead of the pause

function Get-SIV1ParityWriteSwitches { <# PURE. The tagging write switches the import turns off. #> @('SI_AssetTagging_Enabled', 'SI_AssetTagging_Apply', 'SI_Pro_AssetTagging_Apply') }
function Get-SIV1ParitySource { <# PURE. What a row the import forced off says about itself. #> 'the v2.2 import check: writes off after the import from v2.2' }
function Wait-SIV1Parity { <# The pause before the second read of the check. #> param([int]$Seconds) if ($script:SIV1ParitySleep) { & $script:SIV1ParitySleep $Seconds } else { Start-Sleep -Seconds $Seconds } }

function Test-SIV1ParityValueOn {
    <# PURE. Does a stored or imported value switch ON? Only a real true (the catalog's rule; the C# V1Parity.IsOn). #>
    param($Value)
    if ($Value -is [bool]) { return [bool]$Value }
    $t = ([string]$Value).Trim()
    $t -ieq 'true' -or $t -ieq '"true"' -or $t -ieq '$true'
}

function Test-SIV1ParityArmed {
    <# PURE. A close-loop connector ARMED: it may write to another system for real (the vulnerability direction; a ServiceNow
       or REST connector -- a sql connector is SecurityInsight's own record; on, apply, create or close allowed). The C#
       V1Parity.Armed. #>
    param([string]$Kind, [string]$Direction, $Enabled, [string]$Mode, $AllowCreate, $AllowClose)
    $k = ([string]$Kind).Trim().ToLowerInvariant()
    $d = ([string]$Direction).Trim().ToLowerInvariant(); if (-not $d) { $d = 'vulnerability' }
    ($k -eq 'servicenow' -or $k -eq 'rest') -and $d -eq 'vulnerability' -and (Test-SIV1ParityValueOn $Enabled) -and
        ([string]$Mode).Trim() -ieq 'apply' -and ((Test-SIV1ParityValueOn $AllowCreate) -or (Test-SIV1ParityValueOn $AllowClose))
}

function Test-SIV1ParityApplies {
    <# PURE. Does this import carry tenant-WRITING configuration from v2.2? A tagging write switch among the settings, an
       asset-tagging rule / config item, or a ServiceNow close-loop connector. No = a fresh install's import: nothing forced,
       no record (the gate stays away from an install that never ran v2.2). #>
    param([object[]]$SettingRows = @(), [object[]]$ItemRows = @(), [object[]]$Connectors = @())
    $switches = @(Get-SIV1ParityWriteSwitches)
    if (@($SettingRows | Where-Object { $_ -and $switches -contains [string]$_.Name }).Count) { return $true }
    if (@($ItemRows | Where-Object { $_ -and [string]$_.Kind -eq 'assettagging' }).Count) { return $true }
    if (@($Connectors | Where-Object { $_ -and $_.Disarmed }).Count) { return $true }
    $false
}

function Get-SIV1ParityExistingSql {
    <# PURE. The switches' rows already in the database, at every scope (the import forces each one that is ON off). #>
    "IF OBJECT_ID(N'cfg.Setting') IS NOT NULL SELECT Name, Scope, ValueJson FROM cfg.Setting WHERE Name IN (N'SI_AssetTagging_Enabled', N'SI_AssetTagging_Apply', N'SI_Pro_AssetTagging_Apply');"
}

function Get-SIV1ParitySettingRows {
    <#
        PURE. The settings plan's rows with the tagging write switches forced OFF: every imported value of a switch becomes
        false (at its own scope); every row ALREADY in the database that is on (-Existing: Name, Scope, ValueJson -- an
        engine:<x> scope included) is written false at its scope; and each switch is written false at the solution scope
        even when neither set it. Returns @{ Rows (the rows to write); Forced = @(@{ Name; Scope; Was (the text, '' = not set) }) }.
    #>
    param([object[]]$Rows = @(), [object[]]$Existing = @())
    $out = [System.Collections.Generic.List[object]]::new()
    $forced = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $switches = @(Get-SIV1ParityWriteSwitches); $offSource = Get-SIV1ParitySource
    $off = { param([string]$Name, [string]$Scope, [string]$Was, $Line, [string]$From)
        $out.Add([pscustomobject]@{ Name = $Name; Scope = $Scope; Value = $false; Line = $Line; Source = $offSource })
        $forced.Add([pscustomobject]@{ Name = $Name; Scope = $Scope; Was = $Was; From = $From })
        $seen[('{0}|{1}' -f $Name, $Scope).ToLowerInvariant()] = $true }
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        if ($switches -notcontains [string]$r.Name) { $out.Add($r); continue }
        & $off ([string]$r.Name) ([string]$r.Scope) $(if ($null -eq $r.Value) { '' } else { [string]$r.Value }) $r.Line 'files'
    }
    foreach ($e in @($Existing | Where-Object { $null -ne $_ -and $switches -contains [string]$_.Name })) {
        if ($seen.ContainsKey(('{0}|{1}' -f $e.Name, $e.Scope).ToLowerInvariant())) { continue }
        if (-not (Test-SIV1ParityValueOn $e.ValueJson)) { continue }
        & $off ([string]$e.Name) ([string]$e.Scope) (([string]$e.ValueJson).Trim()) $null 'database'
    }
    foreach ($n in $switches) {
        if ($seen.ContainsKey(('{0}|solution' -f $n).ToLowerInvariant())) { continue }
        & $off $n 'solution' '' $null 'files'
    }
    @{ Rows = $out.ToArray(); Forced = $forced.ToArray() }
}

function Get-SIV1ParityConnector {
    <# PURE. A connector definition as the import writes it: a ServiceNow connector DISARMED (mode whatif, create off, close
       off); any other kind as it is. @{ Definition; Disarmed; Was }. #>
    param([Parameter(Mandatory)]$Definition)
    $kind = ([string]$Definition.Kind).Trim().ToLowerInvariant()
    if ($kind -ne 'servicenow') { return @{ Definition = $Definition; Disarmed = $false; Was = '' } }
    $was = 'mode {0}, create {1}, close {2}' -f $Definition.Mode, [bool]$Definition.AllowCreate, [bool]$Definition.AllowClose
    $d = [ordered]@{}
    foreach ($k in @($Definition.Keys)) { $d[$k] = $Definition[$k] }
    $d.Mode = 'whatif'; $d.AllowCreate = $false; $d.AllowClose = $false
    @{ Definition = $d; Disarmed = $true; Was = $was }
}

function New-SIV1ParityRecord {
    <# PURE. The parity record (compact JSON) the import writes: not checked yet -- OPEN, never 0. #>
    param([object[]]$Forced = @(), [string[]]$Disarmed = @(), [string]$ImportedBy = '', [datetime]$NowUtc = [datetime]::UtcNow)
    $o = [ordered]@{
        state = 'not-checked'
        importedUtc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        importedBy = $ImportedBy
        differences = $null
        perKind = [ordered]@{}
        writesOff = @($Forced | ForEach-Object { [string]$_.Name } | Select-Object -Unique)
        connectorsDisarmed = @($Disarmed | Where-Object { $_ })
        note = 'not compared with v2.2 yet: writes stay off after a v2.2 import until an admin confirms the open differences; the automatic comparison with v2.2 comes in a later version'
    }
    ConvertTo-Json -InputObject $o -Compress -Depth 5
}

function Get-SIV1ParityRecordSql {
    <# PURE. The one statement that keeps the record (parameters @Value, @By). #>
    "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL MERGE cfg.InstallState AS t USING (SELECT N'V1Parity' AS Name) AS s ON t.Name = s.Name " +
    "WHEN MATCHED THEN UPDATE SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By " +
    "WHEN NOT MATCHED THEN INSERT (Name, Value, UpdatedBy) VALUES (N'V1Parity', @Value, @By);"
}

function Get-SIV1ParityStatusSql {
    <# PURE. The parity record and its confirmation, as one read (Name, Value). #>
    "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Name, Value FROM cfg.InstallState WHERE Name IN (N'V1Parity', N'V1ParityConfirmed');"
}

function Get-SIV1ParityWords {
    <# PURE. The open differences in words -- the text a confirmation repeats (the C# V1Parity.Words). #>
    param([string]$State, $Differences, [System.Collections.IDictionary]$PerKind = @{})
    if ($State -eq 'not-checked' -or $null -eq $Differences) { return 'not compared with v2.2 yet: the tags v2.2 wrote may differ from what this version would write' }
    $kinds = @($PerKind.Keys | Where-Object { [int]$PerKind[$_] -gt 0 } | Sort-Object -Property @{ Expression = { [string]$_ } } -CaseSensitive |
        ForEach-Object { '{0} {1}' -f $_, ([int]$PerKind[$_]).ToString([Globalization.CultureInfo]::InvariantCulture) })
    $per = $kinds -join ', '
    '{0} open difference(s) with v2.2{1}' -f ([int]$Differences).ToString([Globalization.CultureInfo]::InvariantCulture), $(if ($per) { ': ' + $per } else { '' })
}

function ConvertTo-SIV1ParityStatus {
    <#
        PURE. The rows of Get-SIV1ParityStatusSql -> @{ Present; Open; Confirmed; Held; Words; Record; Confirmation }.
        No record = nothing to hold (an install that never imported from v2.2). The record read as the C# reader reads it:
        "equal" with differences is not believed, "differences" without a count = not checked, unreadable = OPEN.
        Confirmed = the confirmation names THIS record (a new import or a new comparison opens it again).
        Held = Open and not Confirmed: no tenant write.
    #>
    param([object[]]$Rows = @())
    $rec = $null; $conf = $null
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $n = if ($r.PSObject.Properties['Name']) { [string]$r.Name } elseif ($r -is [System.Collections.IDictionary] -and $r.Contains('Name')) { [string]$r['Name'] } else { 'V1Parity' }
        $v = if ($r.PSObject.Properties['Value']) { [string]$r.Value } elseif ($r -is [System.Collections.IDictionary]) { [string]$r['Value'] } else { '' }
        if ($n -eq 'V1ParityConfirmed') { $conf = $v } elseif ($n -eq 'V1Parity') { $rec = $v }
    }
    if ([string]::IsNullOrWhiteSpace($rec)) { return @{ Present = $false; Open = $false; Confirmed = $false; Held = $false; Words = ''; Record = $null; Confirmation = $conf } }
    $state = 'not-checked'; $diff = $null; $per = [ordered]@{}
    try {
        $o = $rec | ConvertFrom-Json -ErrorAction Stop
        $s = ([string]$o.state).Trim().ToLowerInvariant()
        if ($s -in 'not-checked', 'differences', 'equal') { $state = $s }
        if ($null -ne $o.differences -and "$($o.differences)" -match '^\d+$') { $diff = [int]$o.differences }
        if ($o.perKind) { foreach ($p in $o.perKind.PSObject.Properties) { if ("$($p.Value)" -match '^\d+$' -and $p.Name.Length -le 40) { $per[$p.Name] = [int]$p.Value } } }
    } catch { $state = 'not-checked' }
    if ($state -eq 'equal' -and $diff -gt 0) { $state = 'differences' }
    if ($state -eq 'differences' -and $null -eq $diff) { $state = 'not-checked' }
    if ($state -eq 'not-checked') { $diff = $null }
    $open = -not ($state -eq 'equal' -and ([int]$diff) -eq 0)
    $confirmed = $false
    if ($conf) { try { $c = $conf | ConvertFrom-Json -ErrorAction Stop; $confirmed = ([string]$c.record) -ceq $rec } catch { $confirmed = $false } }
    @{ Present = $true; Open = $open; Confirmed = $confirmed; Held = ($open -and -not $confirmed); Words = (Get-SIV1ParityWords -State $state -Differences $diff -PerKind $per); Record = $rec; Confirmation = $conf }
}

function Get-SIV1ParityStatus {
    <# The parity status of the install's Pro database (-Invoke: the store's invoke). THROWS when it cannot be read --
       the caller decides (a run holds; a writer refuses). #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    ConvertTo-SIV1ParityStatus -Rows @(& $Invoke (Get-SIV1ParityStatusSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
}

function New-SIV1ParityConfirmation {
    <# PURE. The confirmation (compact JSON) that names THIS record: { record, words, by, utc }. #>
    param([Parameter(Mandatory)][string]$Record, [Parameter(Mandatory)][string]$Words, [string]$By = '', [datetime]$NowUtc = [datetime]::UtcNow)
    ConvertTo-Json -Compress -InputObject ([ordered]@{ record = $Record; words = $Words; by = $By; utc = $NowUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) })
}

function Get-SIV1ParityRefusal {
    <# PURE. Why a write is not switched on (the C# V1Parity.Refusal, with the command line's way to confirm). #>
    param([Parameter(Mandatory)][string]$Words)
    ('not switched on: the v2.2 import check is open ({0}). Writes stay off after a v2.2 import until an admin confirms the open differences; ' +
     'the automatic comparison with v2.2 comes in a later version. Confirm them where the write is switched on: the setting on the Settings page, ' +
     'the connector on its Connectors page -- or here with -ParityConfirm ''{0}''.') -f $Words
}

function Test-SIV1ParityWrite {
    <#
        THE WRITER CHECK of the command-line writers (Set-SIProSetting, Set-SIConnector): -TurnsOn = the write switches a
        tenant write ON (from not on). Returns @{ Refusal ('' = allowed); Confirmation (the JSON to record, or $null) }.
        Open and not confirmed: allowed only with -Confirm = the exact words, and then the confirmation is recorded.
        A status that cannot be read REFUSES (never "no record").
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [bool]$TurnsOn, [string]$Confirm = '', [string]$By = '',
          # it is ALREADY on / armed at the target: no confirmation asked -- but while the check holds, the write is guarded so
          # that "already on" is checked again UNDER LOCK inside the write (it may have been switched off in between)
          [bool]$WasOn)
    if (-not $TurnsOn) { return @{ Refusal = ''; Confirmation = $null; Status = $null; WasOn = $false } }
    $st = $null
    try { $st = Get-SIV1ParityStatus -Invoke $Invoke } catch { return @{ Refusal = ('not switched on: the v2.2 import check could not be read ({0}) -- try again' -f (("$($_.Exception.Message)") -split "`n")[0]); Confirmation = $null; Status = $null; WasOn = $false } }
    if (-not $st.Held) { return @{ Refusal = ''; Confirmation = $null; Status = $st; WasOn = $false } }
    if ($WasOn) { return @{ Refusal = ''; Confirmation = $null; Status = $st; WasOn = $true } }
    if (([string]$Confirm).Trim() -cne $st.Words) { return @{ Refusal = (Get-SIV1ParityRefusal -Words $st.Words); Confirmation = $null; Status = $st; WasOn = $false } }
    @{ Refusal = ''; Confirmation = (New-SIV1ParityConfirmation -Record $st.Record -Words $st.Words -By $By); Status = $st; WasOn = $false }
}

function Get-SIV1ParityGuardSql {
    <#
        PURE. The T-SQL a writer puts INSIDE its write transaction when it switches a tenant write on against a parity record
        it had read (no check-then-act gap): the record and its confirmation are read again under UPDLOCK / HOLDLOCK; when
        either is not what the check saw (@ParitySeen, @ParityConfirmSeen) the write THROWS (51560) and nothing is written;
        a write let on because it was ALREADY on (@ParityWasOn = 1) is checked again under lock with -WasOnSql (the writer's
        own "already on / armed" test) and THROWS when it no longer is; a confirmation the check accepted (@ParityConfirmValue)
        is recorded in the same transaction through cfg.V1ParityConfirm (sql\si-pro-settings.sql; @ParityBy).
        The C# twin: V1Parity.SettingsGuardSql / ConnectorGuardSql (the same statements).
    #>
    param([Parameter(Mandatory)][string]$WasOnSql)
    $head = @'
IF @ParityGuard = 1 AND OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    DECLARE @pv nvarchar(max) = (SELECT Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'V1Parity');
    DECLARE @pc nvarchar(max) = (SELECT Value FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'V1ParityConfirmed');
    IF ISNULL(@pv, N'') COLLATE Latin1_General_BIN2 <> ISNULL(@ParitySeen, N'') COLLATE Latin1_General_BIN2
       OR ISNULL(@pc, N'') COLLATE Latin1_General_BIN2 <> ISNULL(@ParityConfirmSeen, N'') COLLATE Latin1_General_BIN2
        THROW 51560, N'not switched on: the v2.2 import check changed while this was written -- nothing was written; try again', 1;
    IF @ParityWasOn = 1 AND NOT EXISTS (
'@
    $tail = @'
)
        THROW 51560, N'not switched on: the v2.2 import check changed while this was written -- nothing was written; try again', 1;
    IF @ParityConfirmValue IS NOT NULL
        EXEC cfg.V1ParityConfirm @Record = @pv, @Value = @ParityConfirmValue, @By = @ParityBy;
END;
'@
    $head + "`n" + $WasOnSql + "`n" + $tail
}

function Get-SIV1ParitySettingWasOnSql {
    <# PURE. The setting writers' "already on" under lock (the C# V1Parity.SettingWasOnSql). #>
    'SELECT 1 FROM cfg.Setting WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name AND Scope = @Scope AND LOWER(LTRIM(RTRIM(ValueJson))) IN (N''true'', N''"true"'')'
}

function Get-SIV1ParityConnectorWasArmedSql {
    <# PURE. The connector writers' "already armed" under lock (the C# V1Parity.ConnectorWasArmedSql). #>
    'SELECT 1 FROM cfg.Connector WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name AND LOWER(Kind) IN (N''servicenow'', N''rest'') AND LOWER(ISNULL(NULLIF(LTRIM(RTRIM(Direction)), N''''), N''vulnerability'')) = N''vulnerability'' AND Enabled = 1 AND LOWER(Mode) = N''apply'' AND (AllowCreate = 1 OR AllowClose = 1)'
}

function Get-SIV1ParityGuardParams {
    <# PURE. The parameters of Get-SIV1ParityGuardSql from a Test-SIV1ParityWrite result ($null = no guard). #>
    param($Check, [string]$By = '')
    $st = if ($Check) { $Check.Status } else { $null }
    $on = [bool]($st -and $st.Present)
    [ordered]@{ ParityGuard = $(if ($on) { 1 } else { 0 }); ParitySeen = $(if ($on) { $st.Record } else { $null }); ParityConfirmSeen = $(if ($on) { $st.Confirmation } else { $null })
                ParityConfirmValue = $(if ($Check) { $Check.Confirmation } else { $null }); ParityBy = $By; ParityWasOn = $(if ($on -and $Check.WasOn) { 1 } else { 0 }) }
}

function Resolve-SIV1ParityHold {
    <#
        THE RUN-TIME CHECK (asset tagging, the close-loop connectors): while the v2.2 import check is OPEN and NOT CONFIRMED
        nothing is written to the tenant, whatever a setting says -- the run goes on read-only, said in ONE line (-Log
        { param($level, $text) }). -Invoke: the Pro database's invoke; $null = no Pro database (no v2.2 import there: no hold).
        A READ FAILURE (review round 3, LOW 5 -- the rule chosen): the read is tried ONCE MORE after a short pause (a transient
        error then decides nothing); still unreadable = it cannot be told whether this install ever imported from v2.2, so it
        HOLDS (fail closed) for THIS run only, said plainly -- the next run decides again. No marker outside the database exists
        that a run could read when the database cannot be read (the record IS the marker; a marker in the same database
        fails with it), so "never imported" cannot be proven while the read fails. Returns @{ Held; Line }.
    #>
    param([scriptblock]$Invoke, [string]$What = 'the tenant writes', [scriptblock]$Log)
    if (-not $Invoke) { return @{ Held = $false; Line = '' } }
    $line = ''
    try {
        $st = $null
        try { $st = Get-SIV1ParityStatus -Invoke $Invoke }
        catch { Wait-SIV1Parity 5; $st = Get-SIV1ParityStatus -Invoke $Invoke }   # once more: a transient error decides nothing
        if (-not $st.Held) { return @{ Held = $false; Line = '' } }
        $line = ('{0}: READ-ONLY this run -- the v2.2 import check is open ({1}) and no admin has confirmed it; writes stay off after a v2.2 import until an admin confirms the open differences where the write is switched on (Settings, or the connector''s page)' -f $What, $st.Words)
    } catch {
        $line = ('{0}: READ-ONLY this run -- the v2.2 import check could not be read, twice ({1}); it cannot be told whether this install imported from v2.2, so nothing is written this run -- the next run decides again' -f $What, (("$($_.Exception.Message)") -split "`n")[0])
    }
    if ($Log) { & $Log 'WARN' $line }
    @{ Held = $true; Line = $line }
}

function New-SIV1ParityDataOutHoldCheck {
    <#
        THE RUN-TIME CHECK for the data-out step (coordinator 2026-12-05: the imported ServiceNow connector can be the
        data-out one -- a hold with an exception is no hold): a HoldCheck for Invoke-SIDataOut (engine\data-out\SI-DataOut.ps1)
        that HOLDS every ServiceNow output (connector data-out-servicenow-*: it writes into the customer's ServiceNow) while
        the v2.2 import check is open and not confirmed -- the output writes nothing this run, its result is 'held' with ONE
        plain line, what it last sent stays. Every other output goes to -Inner (the data health hold) exactly as before.
        The check is read ONCE, here. No Pro database or no parity record = -Inner returned AS IT IS (nothing changes).
        -FailClosedWhy: the check could not be made -- the ServiceNow outputs are held with that reason.
    #>
    param([scriptblock]$Invoke, [scriptblock]$Inner, [string]$FailClosedWhy = '')
    $why = ''
    if ($FailClosedWhy) { $why = 'the ServiceNow outputs: READ-ONLY this run -- the v2.2 import check could not be made ({0}); nothing is sent until it can be' -f $FailClosedWhy }
    else {
        $h = Resolve-SIV1ParityHold -Invoke $Invoke -What 'the ServiceNow outputs'
        if (-not $h.Held) { return $Inner }
        $why = $h.Line
    }
    # the held state lives in this file's script scope (never a closure: a closure cannot see the functions the handed seam
    # names -- SIv3-EntryPointLoads); the block is called in the same run that made it
    $script:SIV1ParityDataOutWhy = $why
    $script:SIV1ParityDataOutInner = $Inner
    {
        param([string]$Connector)
        if (([string]$Connector) -like 'data-out-servicenow*') { return [pscustomobject]@{ Held = $true; Reason = $script:SIV1ParityDataOutWhy } }
        if ($script:SIV1ParityDataOutInner) { & $script:SIV1ParityDataOutInner $Connector } else { $null }
    }
}

function Get-SIV1ParityLines {
    <# PURE. The import report's section about the v2.2 import check, one line each. #>
    param([object[]]$Forced = @(), [object[]]$Connectors = @(), [bool]$Applied)
    $w = if ($Applied) { 'written' } else { 'would be written' }
    $l = [System.Collections.Generic.List[string]]::new()
    $l.Add(('The v2.2 import check: the tenant writes stay OFF after the import from v2.2 -- {0}:' -f $w))
    foreach ($f in $Forced) { $l.Add(('  {0} ({1}) = off{2}' -f $f.Name, $f.Scope, $(if ($f.Was) { ' -- the {0} said {1}' -f $(if ($f.From -eq 'database') { 'database' } else { 'files' }), $f.Was } else { '' }))) }
    foreach ($c in @($Connectors | Where-Object { $_.Disarmed })) { $l.Add(('  connector {0} disarmed: mode whatif, create off, close off -- the files said {1}' -f $c.Definition.Name, $c.Was)) }
    $l.Add('  Not compared with v2.2 yet: the writes stay off until an admin confirms the open differences; the automatic comparison with v2.2 comes in a later version.')
    $l.Add('  Switching a write on (Settings > Asset tagging, or arming the ServiceNow connector) asks for a confirmation that names the open differences.')
    $l.ToArray()
}
