#Requires -Version 5.1
<#
    SecurityInsight -- THE UPDATER'S RIGHT TO CHANGE THE SIZE OF THE INSTALL'S OWN DATABASE (3.1.131, Invardia's decision). The updater keeps
    the Pro database at the product's size and changes it on a signed support request. Normally nothing is given here: its Contributor on
    the install's resource group covers it. Only where no role of the updater allows the change (an updater with narrower roles) setup
    gives it ONE custom role with exactly read and write of a database (Microsoft.Sql/servers/databases/read, .../write), assigned on
    that ONE database, and reads it back. Only for a database in the install's own resource group: the updater gets nothing elsewhere.
      * only the setup gives it, with the sign-in of the person who runs it; the updater never gives itself a right;
      * only added: no role and no assignment is ever changed or taken away. The engine's identity gets nothing here.
    -Arm { param($Method, $Path, $ApiVersion, $Body) } ('LIST' = every item; 'GET' = $null when not there). REST only; PS 5.1 and 7.
#>

function Get-SISqlSizeRightActions { @('Microsoft.Sql/servers/databases/read', 'Microsoft.Sql/servers/databases/write') }

function Test-SISqlSizeRightRole {
    <# PURE. Does ONE role definition (ARM shape) allow databases/write? Each permission entry by itself, as Azure judges it. #>
    param($Definition)
    if ($null -eq $Definition -or -not $Definition.PSObject.Properties['properties']) { return $false }
    $hit = { param($list) foreach ($p in @($list)) { if ("$p" -and (Get-SISqlSizeRightActions)[1] -match ('^(?i)' + ([regex]::Escape("$p") -replace '\\\*', '.*') + '$')) { return $true } }; $false }
    foreach ($e in @($Definition.properties.permissions)) {
        if ($null -eq $e) { continue }
        $not = if ($e.PSObject.Properties['notActions']) { $e.notActions } else { @() }
        if ((& $hit $e.actions) -and -not (& $hit $not)) { return $true }
    }
    $false
}

function Get-SISqlSizeRightId {
    <# PURE. A stable GUID of -Parts: a second run writes the same role and the same assignment. #>
    param([Parameter(Mandatory)][string[]]$Parts)
    $md5 = [System.Security.Cryptography.MD5]::Create()
    try { (New-Object System.Guid (, [byte[]]$md5.ComputeHash([Text.Encoding]::UTF8.GetBytes((@('si-sql-size') + $Parts -join '|').ToLowerInvariant())))).ToString() } finally { $md5.Dispose() }
}

function Grant-SISqlSizeRight {
    <#
        The right for -PrincipalId (the updater's identity) on -Database of -Server (its name or full name), given only when missing, read
        back. Returns @{ State = present | granted | NO-READ | FAILED | none; Line }. NEVER throws. -Sleep: test seam.
    #>
    param([Parameter(Mandatory)][scriptblock]$Arm, [Parameter(Mandatory)][string]$PrincipalId, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup, [string]$Server, [string]$Database,
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s })
    $api = '2022-04-01'; $out = { param($s, $l) [pscustomobject]@{ State = $s; Line = $l } }
    $srv = ("$Server".Trim() -split '\.')[0]; $db = "$Database".Trim()
    if (-not $srv -or -not $db) { return (& $out 'none' 'the right to change the size of the database: this install has no Pro database') }
    try {
        $grp = '/subscriptions/{0}/resourceGroups/{1}' -f $SubscriptionId, $ResourceGroup
        $dbId = '{0}/providers/Microsoft.Sql/servers/{1}/databases/{2}' -f $grp, $srv, $db
        if (-not (& $Arm 'GET' $dbId '2021-11-01' $null)) { return (& $out 'none' ('the right to change the size of the database: {0} is not in the install''s own resource group (or not made yet) -- nothing is given' -f $db)) }
        # what the identity holds on the database or above it, through its groups too
        $holds = {
            foreach ($a in @(& $Arm 'LIST' ($dbId + '/providers/Microsoft.Authorization/roleAssignments?$filter=' + [uri]::EscapeDataString("assignedTo('$PrincipalId')")) $api $null | ForEach-Object { $_ })) {
                if ($null -eq $a) { continue }
                $at = ([string]$a.properties.scope).TrimEnd('/')
                if ($at -and -not ($dbId + '/').StartsWith($at + '/', [StringComparison]::OrdinalIgnoreCase)) { continue }
                if (Test-SISqlSizeRightRole (& $Arm 'GET' ([string]$a.properties.roleDefinitionId) $api $null)) { return $true }
            }
            $false
        }
        if (& $holds) { return (& $out 'present' 'the right to change the size of the database -- present') }
        $role = Get-SISqlSizeRightId @($grp, $srv, $db)
        $roleId = '{0}/providers/Microsoft.Authorization/roleDefinitions/{1}' -f $grp, $role
        # (a role's name is unique in the whole tenant, so it carries the server's name, which is unique too)
        if (-not (& $Arm 'GET' $roleId $api $null)) {
            $null = & $Arm 'PUT' $roleId $api ([ordered]@{ properties = [ordered]@{
                roleName = ('SecurityInsight database size ({0}/{1})' -f $srv, $db); type = 'CustomRole'; assignableScopes = @($grp)
                description = 'Read one SecurityInsight database and change its size. Used by the SecurityInsight updater.'
                permissions = @([ordered]@{ actions = @(Get-SISqlSizeRightActions); notActions = @(); dataActions = @(); notDataActions = @() }) } })
        }
        $put = '{0}/providers/Microsoft.Authorization/roleAssignments/{1}' -f $dbId, (Get-SISqlSizeRightId @($dbId, $PrincipalId, $role))
        $body = [ordered]@{ properties = [ordered]@{ roleDefinitionId = $roleId; principalId = $PrincipalId; principalType = 'ServicePrincipal' } }
        # Azure knows a new role only after a moment
        foreach ($p in 0, 10, 20, 30) {
            if ($p) { & $Sleep $p }
            try { $null = & $Arm 'PUT' $put $api $body; break }
            catch { if ("$($_.Exception.Message)" -match '(?i)RoleAssignmentExists|already exists') { break }; if ($p -eq 30 -or "$($_.Exception.Message)" -notmatch '(?i)RoleDefinitionDoesNotExist|does not exist|not be found|not found') { throw } }
        }
        foreach ($p in 0, 5, 10, 20) { if ($p) { & $Sleep $p }; try { if (& $holds) { return (& $out 'granted' ('the right to change the size of the database {0} (read and write of this one database) -- given and read back' -f $db)) } } catch { } }
        & $out 'NO-READ' ('the right to change the size of the database {0} was given, but it does not read back yet -- run setup again to check it' -f $db)
    } catch { & $out 'FAILED' ('the right to change the size of the database could not be given ({0}) -- run setup again as somebody who may give roles' -f ("$($_.Exception.Message)" -split "`n")[0]) }
}
