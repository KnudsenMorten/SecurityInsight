#Requires -Version 5.1
<#
    SecurityInsight -- #865 (owner 2026-10-21: "turn off test mode, my mistake" / "for the sql it should be on always"):
    SI'S OWN SQL CLOSE-LOOP TARGET IS ALWAYS ON.

    The connector of kind sql, direction vulnerability (`vulnerability-sql`) is SecurityInsight's own record of every
    vulnerability's lifecycle -- the source of Changes & trends > Vulnerabilities over time and Vulnerabilities per
    collection. The import created it with Mode 'whatif', AllowCreate 0, AllowClose 0, so it recorded nothing and both pages
    stayed empty. New installs / the import now create it apply + create + close (Get-SIConnectorImportPlan); the web app
    saves it so (ConnectorRepository.AlwaysOn).

    EXISTING INSTALLS reach that state through the update (Invoke-SIContainerUpdate.ps1 step 9k), on EVERY update -- the
    rule is "always on", not a one-time default, so there is no marker:
      * every cfg.Connector row of kind sql + direction vulnerability that is not apply / create / close is set to
        Mode 'apply', AllowCreate 1, AllowClose 1 -- ONE transaction per connector with its cfg.ChangeLog row
        (Name 'connector/<name>', Scope 'connector', Kind 'connector'; the Connectors page's history shows it), only while
        the row is still off (a row a person changed meanwhile is left);
      * READ BACK afterwards: a row that did not reach apply / create / close is said, as a warning;
      * a connector to a CUSTOMER system (servicenow, rest) and the SQL CMDB hand-off (sql + cmdb) are never touched --
        the statements name kind 'sql' AND direction 'vulnerability';
      * Enabled is left as it is (switching a connector on or off stays the customer's); a switched-off one is said.

    AN INSTALL THAT HAS NONE gets it (-Server / -Database: the install's own Pro database). Since the settings live in the
    database nobody wrote this row at a new install, and the ticket step ended every run with "no list to be written to".
    With no row of kind sql + direction vulnerability at all: `vulnerability-sql` is created switched on, apply, create and
    close, with the settings the import writes (Get-SIConnectorImportPlan: server and database), ONE transaction with its
    cfg.ChangeLog row, read back. NOT when a person removed it on purpose (the newest cfg.ChangeLog row about it is a removal,
    'Reset'): that is said and left. The guided install makes the same call when it writes the settings, so the row is there
    before the first run. The limits and guards of the ticket step are its own and are not touched here.
    Pro only (the Pro database). Never throws (Invoke-SIOwnSqlConnectorOn); -WhatIf (-DetectOnly) plans only.
    PURE planning (Get-SIOwnSqlConnectorPlan) over a SQL seam.
#>

if (-not (Get-Command -Name Invoke-SISqlWriteUnit -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, '..', '..', 'engine', '_shared', 'SI-SqlRetry.ps1')) }   # a settings write, run again as a whole when the history refuses it
$script:SIOwnSqlConnector = @{
    By     = 'SecurityInsight update'
    Reason = 'SecurityInsight''s own SQL vulnerability target is always on (apply, create and close): in test mode it records nothing and Changes & trends stays empty (owner decision 2026-10-21)'
    # the row a new install gets: the name the import and the Get Started page use
    Name         = 'vulnerability-sql'
    CreateReason = 'SecurityInsight''s own list of every vulnerability''s lifecycle was missing: without it no ticket is opened, updated or closed and Changes & trends stays empty'
}
# a removal of the own target on record: the newest change of that connector is 'Reset' (what the Connectors page and
# Set-SIConnector write when a person removes one; no program does). A value that is not JSON counts by the name alone.
$script:SIOwnSqlConnectorRemovedSql = @'
SELECT TOP (1) l.Name, l.ChangedAt FROM cfg.ChangeLog l
WHERE l.Scope = N'connector' AND l.Action = N'Reset'
  AND (l.Name = N'connector/vulnerability-sql' OR (LOWER(CASE WHEN ISJSON(l.OldValue) = 1 THEN JSON_VALUE(l.OldValue, '$.Kind') END) = N'sql'
       AND LOWER(ISNULL(CASE WHEN ISJSON(l.OldValue) = 1 THEN JSON_VALUE(l.OldValue, '$.Direction') END, N'vulnerability')) = N'vulnerability'))
  AND NOT EXISTS (SELECT 1 FROM cfg.ChangeLog n WHERE n.Scope = N'connector' AND n.Name = l.Name AND n.ChangeId > l.ChangeId)
ORDER BY l.ChangeId DESC
'@

function Test-SIOwnSqlConnectorOn {
    <# PURE. Is the row on: Mode apply, AllowCreate and AllowClose set (bit, int, bool or text). #>
    param([Parameter(Mandatory)]$Row)
    $g = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $p = $r.PSObject.Properties[$n]; if ($p) { $p.Value } else { $null } } }
    $bit = { param($v) if ($v -is [bool]) { $v } else { [string]$v -match '^(?i)(1|true)$' } }
    ([string](& $g $Row 'Mode')).Trim().ToLowerInvariant() -eq 'apply' -and (& $bit (& $g $Row 'AllowCreate')) -and (& $bit (& $g $Row 'AllowClose'))
}

function Get-SIOwnSqlConnectorPlan {
    <#
        PURE. -Rows: the cfg.Connector rows (Name, Kind, Direction, Enabled, Mode, AllowCreate, AllowClose). Only kind sql +
        direction vulnerability are looked at. Returns @{ Change = @(names); Same = @(names); Off = @(switched-off names); Lines }.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $g = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } else { $p = $r.PSObject.Properties[$n]; if ($p) { $p.Value } else { $null } } }
    $change = New-Object System.Collections.Generic.List[string]; $same = New-Object System.Collections.Generic.List[string]
    $off = New-Object System.Collections.Generic.List[string]; $lines = New-Object System.Collections.Generic.List[string]
    foreach ($r in @($Rows | Where-Object { $_ })) {
        $kind = ([string](& $g $r 'Kind')).Trim().ToLowerInvariant(); $dir = ([string](& $g $r 'Direction')).Trim().ToLowerInvariant()
        if (-not $dir) { $dir = 'vulnerability' }
        if ($kind -ne 'sql' -or $dir -ne 'vulnerability') { continue }
        $name = [string](& $g $r 'Name')
        if (Test-SIOwnSqlConnectorOn -Row $r) { $same.Add($name) } else { $change.Add($name) }
        if (-not ([string](& $g $r 'Enabled') -match '^(?i)(1|true)$')) { $off.Add($name) }
    }
    foreach ($n in $change) {
        $lines.Add(("connectors: SecurityInsight's own SQL vulnerability target '{0}' was in test mode (or could not create / close) -- now apply, create and close, so it records every vulnerability's lifecycle (Changes & trends > Vulnerabilities over time / per collection)" -f $n))
    }
    foreach ($n in $off) {
        $lines.Add(("connectors: SecurityInsight's own SQL vulnerability target '{0}' is switched off -- Changes & trends > Vulnerabilities over time stays empty until it is switched on (Connectors)" -f $n))
    }
    [pscustomobject]@{ Change = $change.ToArray(); Same = $same.ToArray(); Off = $off.ToArray(); Lines = $lines.ToArray() }
}

function Get-SIOwnSqlConnectorSql {
    <#
        The Pro database's statements. 'Read': the connectors (none when the table does not exist). 'Apply' (-Name): ONE
        transaction -- the row set to apply / create / close with its cfg.ChangeLog row, only while it is still off and still
        sql + vulnerability; returns Outcome 'changed' | 'same'. 'Removed': the newest removal of the own target that nothing
        came after (one row, or none). 'Create' (-Server, -Database): ONE transaction -- the row with its cfg.ChangeLog row, only
        while there is still no own target, its name is free and no removal is on record; returns Outcome 'created' | 'same' |
        'name-taken' | 'removed' | 'no-table'. Returns @{ Sql; Params }.
    #>
    param([Parameter(Mandatory)][ValidateSet('Read', 'Apply', 'Removed', 'Create')][string]$Statement, [string]$Name, [string]$By = $script:SIOwnSqlConnector.By,
          [string]$Server, [string]$Database)
    if ($Statement -eq 'Removed') {
        return [pscustomobject]@{ Params = @{}; Sql = "IF OBJECT_ID(N'cfg.ChangeLog') IS NOT NULL`n" + $script:SIOwnSqlConnectorRemovedSql.Trim() + ';' }
    }
    if ($Statement -eq 'Create') {
        $settings = ConvertTo-Json -InputObject ([ordered]@{ server = $Server; database = $Database }) -Compress
        return [pscustomobject]@{ Params = [ordered]@{ Name = $script:SIOwnSqlConnector.Name; SettingsJson = $settings; By = $By; Reason = $script:SIOwnSqlConnector.CreateReason }; Sql = @'
SET XACT_ABORT ON;
IF OBJECT_ID(N'cfg.Connector') IS NULL OR OBJECT_ID(N'cfg.ChangeLog') IS NULL
BEGIN
    SELECT N'no-table' AS Outcome;
    RETURN;
END;
DECLARE @no nvarchar(20) = NULL;
BEGIN TRAN;
IF EXISTS (SELECT 1 FROM cfg.Connector WITH (UPDLOCK, HOLDLOCK) WHERE LOWER(Kind) = N'sql' AND LOWER(Direction) = N'vulnerability') SET @no = N'same';
ELSE IF EXISTS (SELECT 1 FROM cfg.Connector WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name) SET @no = N'name-taken';
ELSE IF EXISTS (<REMOVED>) SET @no = N'removed';
IF @no IS NOT NULL
BEGIN
    COMMIT;
    SELECT @no AS Outcome;
    RETURN;
END;
INSERT cfg.Connector (Name, Kind, Direction, Enabled, Mode, AllowCreate, AllowClose, SettingsJson, SecretRefsJson, MappingJson, CreatedBy, UpdatedBy)
VALUES (@Name, N'sql', N'vulnerability', 1, N'apply', 1, 1, @SettingsJson, NULL, NULL, @By, @By);
DECLARE @new nvarchar(max) = (SELECT c.Name, c.Kind, c.Direction, c.Enabled, c.Mode, c.AllowCreate, c.AllowClose, c.SettingsJson, c.SecretRefsJson, c.MappingJson
    FROM cfg.Connector c WHERE c.Name = @Name FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
INSERT cfg.ChangeLog (Name, Scope, Kind, Action, OldValue, NewValue, ChangedBy, Reason)
VALUES (N'connector/' + @Name, N'connector', N'connector', N'Set', NULL, @new, @By, @Reason);
COMMIT;
SELECT N'created' AS Outcome;
'@.Replace('<REMOVED>', $script:SIOwnSqlConnectorRemovedSql.Trim()) }
    }
    if ($Statement -eq 'Read') {
        return [pscustomobject]@{ Params = @{}; Sql = @'
IF OBJECT_ID(N'cfg.Connector') IS NOT NULL
SELECT Name, Kind, Direction, CONVERT(int, Enabled) AS Enabled, Mode, CONVERT(int, AllowCreate) AS AllowCreate, CONVERT(int, AllowClose) AS AllowClose
FROM cfg.Connector ORDER BY Name;
'@ }
    }
    [pscustomobject]@{ Params = [ordered]@{ Name = $Name; By = $By; Reason = $script:SIOwnSqlConnector.Reason }; Sql = @'
SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @old nvarchar(max) = (SELECT c.Name, c.Kind, c.Direction, c.Enabled, c.Mode, c.AllowCreate, c.AllowClose, c.SettingsJson, c.SecretRefsJson, c.MappingJson
    FROM cfg.Connector c WITH (UPDLOCK, HOLDLOCK)
    WHERE c.Name = @Name AND LOWER(c.Kind) = N'sql' AND LOWER(c.Direction) = N'vulnerability' AND (c.Mode <> N'apply' OR c.AllowCreate = 0 OR c.AllowClose = 0)
    FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
IF @old IS NULL
BEGIN
    COMMIT;
    SELECT N'same' AS Outcome;
    RETURN;
END;
UPDATE cfg.Connector SET Mode = N'apply', AllowCreate = 1, AllowClose = 1, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By
WHERE Name = @Name AND LOWER(Kind) = N'sql' AND LOWER(Direction) = N'vulnerability';
DECLARE @new nvarchar(max) = (SELECT c.Name, c.Kind, c.Direction, c.Enabled, c.Mode, c.AllowCreate, c.AllowClose, c.SettingsJson, c.SecretRefsJson, c.MappingJson
    FROM cfg.Connector c WHERE c.Name = @Name FOR JSON PATH, WITHOUT_ARRAY_WRAPPER);
INSERT cfg.ChangeLog (Name, Scope, Kind, Action, OldValue, NewValue, ChangedBy, Reason)
VALUES (N'connector/' + @Name, N'connector', N'connector', N'Set', @old, @new, @By, @Reason);
COMMIT;
SELECT N'changed' AS Outcome;
'@ }
}

function New-SIOwnSqlConnectorRow {
    <#
        The own target where there is none: a removal by a person is said and left; else the row is created and READ BACK (it is
        there, switched on, apply / create / close). -WhatIf: the plan only. THROWS on a database error (Invoke-SIOwnSqlConnectorOn
        turns it into its one warning line). Returns what that function returns.
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database, [string]$By = $script:SIOwnSqlConnector.By, [switch]$WhatIf)
    $rowsOf = { param($x) @($x | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } }) }
    $answer = { param($action, [string[]]$changed, [string]$line) [pscustomobject]@{ Action = $action; Changed = @($changed | Where-Object { $_ }); Lines = @($line | Where-Object { $_ }) } }
    $name = $script:SIOwnSqlConnector.Name
    $left = "connectors: SecurityInsight's own list of vulnerability tickets was removed by a person{0} and is not made again. Until it is added on the Connectors page no ticket is opened, updated or closed in it, and Changes & trends stays empty"
    $q = Get-SIOwnSqlConnectorSql -Statement Removed
    $gone = @(& $rowsOf (& $Sql $q.Sql $q.Params 'reader'))[0]
    if ($gone) {
        $when = ''; if ($gone.ChangedAt -is [datetime]) { $when = ' on ' + $gone.ChangedAt.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) }
        return (& $answer 'removed' @() ($left -f $when))
    }
    if ($WhatIf) { return (& $answer 'plan' @() ("connectors: SecurityInsight's own list of vulnerability tickets '{0}' is missing and would be created, switched on (re-run with -Apply)" -f $name)) }
    $c = Get-SIOwnSqlConnectorSql -Statement Create -Server $Server -Database $Database -By $By
    $outcome = [string]@(& $rowsOf (Invoke-SISqlWriteUnit -Invoke $Sql -Sql $c.Sql -Params $c.Params -Mode reader))[0].Outcome
    if ($outcome -eq 'no-table') { return (& $answer 'none' @() '') }
    if ($outcome -eq 'removed') { return (& $answer 'removed' @() ($left -f '')) }
    if ($outcome -eq 'name-taken') { return (& $answer 'failed' @() ("connectors: SecurityInsight's own list of vulnerability tickets is missing and could not be created: another connector has the name '{0}'. Rename that one on the Connectors page; the next update tries again" -f $name)) }
    # READ BACK: it is there (made now, or by somebody else in the meantime), switched on and able to write
    $r = Get-SIOwnSqlConnectorSql -Statement Read
    $after = Get-SIOwnSqlConnectorPlan -Rows (& $rowsOf (& $Sql $r.Sql $r.Params 'reader'))
    if (-not @($after.Same).Count) { return (& $answer 'failed' @() "connectors: SecurityInsight's own list of vulnerability tickets was created but does not read back as switched on for real -- check the Connectors page; the next update tries again") }
    if ($outcome -ne 'created') { return [pscustomobject]@{ Action = 'same'; Changed = @(); Lines = @($after.Lines) } }
    if (@($after.Off) -contains $name) { return (& $answer 'failed' @() "connectors: SecurityInsight's own list of vulnerability tickets was created but reads back as switched off -- check the Connectors page; the next update tries again") }
    & $answer 'created' @($name) ("connectors: SecurityInsight's own list of vulnerability tickets '{0}' was missing and is created, switched on. The next run opens tickets in it, within the limits that are set" -f $name)
}

function Invoke-SIOwnSqlConnectorOn {
    <#
        The Pro database's part. -Sql { param($Query, $Params, $Mode) } ('reader' -> rows). Never throws. -Server / -Database:
        the install's own Pro database -- with both, a target that is missing is created (New-SIOwnSqlConnectorRow); without them
        a missing one is left as it is ('none'). -By: who the change log names.
        Returns @{ Action = same | changed | created | removed | plan | failed | none; Changed = @(names); Lines }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [switch]$WhatIf, [AllowEmptyString()][string]$Server = '', [AllowEmptyString()][string]$Database = '', [string]$By = $script:SIOwnSqlConnector.By)
    $norm = { param($x) @($x | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [pscustomobject]$_ } else { $_ } }) }
    try {
        $q = Get-SIOwnSqlConnectorSql -Statement Read
        $rows = & $norm (& $Sql $q.Sql $q.Params 'reader')
        $plan = Get-SIOwnSqlConnectorPlan -Rows $rows
        if (-not @($plan.Change).Count -and -not @($plan.Same).Count) {
            if (-not "$Server".Trim() -or -not "$Database".Trim()) { return [pscustomobject]@{ Action = 'none'; Changed = @(); Lines = @() } }
            return (New-SIOwnSqlConnectorRow -Sql $Sql -Server "$Server".Trim() -Database "$Database".Trim() -By $By -WhatIf:$WhatIf)
        }
        if (-not @($plan.Change).Count) { return [pscustomobject]@{ Action = 'same'; Changed = @(); Lines = @($plan.Lines) } }
        if ($WhatIf) { return [pscustomobject]@{ Action = 'plan'; Changed = @(); Lines = @($plan.Lines | ForEach-Object { '{0} (re-run with -Apply)' -f $_ }) } }
        $done = New-Object System.Collections.Generic.List[string]
        foreach ($n in @($plan.Change)) {
            $a = Get-SIOwnSqlConnectorSql -Statement Apply -Name $n -By $By
            $o = & $norm (Invoke-SISqlWriteUnit -Invoke $Sql -Sql $a.Sql -Params $a.Params -Mode reader)
            if (@($o | Where-Object { [string]$_.Outcome -eq 'changed' }).Count) { $done.Add($n) }
        }
        # READ BACK: every own SQL target the plan moved must now be on
        $after = Get-SIOwnSqlConnectorPlan -Rows (& $norm (& $Sql $q.Sql $q.Params 'reader'))
        $still = @($after.Change | Where-Object { $plan.Change -contains $_ })
        if ($still.Count) {
            return [pscustomobject]@{ Action = 'failed'; Changed = $done.ToArray(); Lines = @(('connectors: SecurityInsight''s own SQL vulnerability target {0} is still not apply / create / close after the update set it -- check the Connectors page; the next update tries again' -f (($still | ForEach-Object { "'$_'" }) -join ', '))) }
        }
        [pscustomobject]@{ Action = 'changed'; Changed = $done.ToArray(); Lines = @($plan.Lines) }
    } catch {
        [pscustomobject]@{ Action = 'failed'; Changed = @(); Lines = @(('connectors: SecurityInsight''s own SQL vulnerability target was not checked ({0}) -- the update goes on; the next update tries again' -f $_.Exception.Message)) }
    }
}
