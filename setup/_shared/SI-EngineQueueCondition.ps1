#Requires -Version 5.1
<#
    SECURITYINSIGHT -- THE LIMIT ON THE ENGINE'S ACCOUNT-WIDE QUEUE ROLES (owner decision d9d532f5).

    The Azure condition that keeps "Storage Queue Data Contributor" / "Storage Queue Data Reader" of the engine off the wake queues
    (si-wake-*) and si-support-query. A NEW assignment has it from the start, at every place that gives one (Bootstrap-ContainerAppJob.ps1,
    setup\Grant-SIIdentity.ps1, Initialize-SIInfra.ps1, SI-KedaConvert.ps1, SI-RaWorkerJobs.ps1, SI-RightsGive.ps1); one that is there
    is never written (3.1.124: SI-UpdaterWakeSetup.ps1 Get-SIEngineQueueRoleState names it).

    PURE functions only: no I/O, no other file loaded, no script value -- so any script may load it, and a started script that
    finds its caller's functions finds the whole of it.
#>

function Get-SIEngineQueueLimit {
    <# PURE. The two roles that get the condition, and the queues it keeps them off. #>
    [pscustomobject]@{
        Roles         = [ordered]@{ QueueContributor = '974c5e8b-45b9-4653-ba55-5f855dd0fb88'; Reader = '19e7f393-937e-4f77-808e-94535e297925' }   # Storage Queue Data Contributor / Reader
        ExcludePrefix = 'si-wake-'
        ExcludeNames  = @('si-support-query')
    }
}

function Get-SIEngineQueueCondition {
    <#
        PURE. THE CONDITION on the engine's account-wide queue roles (Storage Queue Data Contributor / Reader): every queue
        MESSAGE action is allowed only on a queue whose name does NOT start with 'si-wake-' and is NOT 'si-support-query'
        (ABAC version 2.0, the queue name attribute). Any other action of the role is not touched by it.
        -RoleId names the role the condition is for -- it names ONLY that role's queue message data actions (Azure
        refuses a condition naming an action the role does not have: 400 InvalidRoleAssignmentCondition). Storage Queue Data
        Reader (19e7f393): messages/read only; Storage Queue Data Contributor (974c5e8b): read, write, delete, process (its write
        covers putting a message; messages/add is not one of its actions); no / any other role: those and add.
    #>
    param([string]$RoleId = '')
    $c = Get-SIEngineQueueLimit
    $rid = "$RoleId".Trim().ToLowerInvariant()
    $verbs = if ($rid -eq $c.Roles.Reader) { @('read') } elseif ($rid -eq $c.Roles.QueueContributor) { @('read', 'write', 'delete', 'process/action') } else { @('read', 'write', 'delete', 'add/action', 'process/action') }
    $acts = $verbs | ForEach-Object { "  !(ActionMatches{'Microsoft.Storage/storageAccounts/queueServices/queues/messages/$_'})" }
    $attr = '@Resource[Microsoft.Storage/storageAccounts/queueServices/queues:name]'
    $not = @(("  {0} StringNotStartsWithIgnoreCase '{1}'" -f $attr, $c.ExcludePrefix)) + @($c.ExcludeNames | ForEach-Object { "  {0} StringNotEqualsIgnoreCase '{1}'" -f $attr, $_ })
    @('(', ' (', ($acts -join "`n  AND`n"), ' )', ' OR', ' (', ($not -join "`n  AND`n"), ' )', ')') -join "`n"
}

function Test-SIEngineQueueConditionExcludes {
    <# PURE. Does the condition keep the engine's account-wide queue roles OFF queue -Queue? (The same rule as the text above.) #>
    param([Parameter(Mandatory)][string]$Queue)
    $c = Get-SIEngineQueueLimit
    $q = $Queue.Trim().ToLowerInvariant()
    $q.StartsWith($c.ExcludePrefix) -or (@($c.ExcludeNames) -contains $q)
}

function Test-SIEngineQueueConditionIsOurs {
    <# PURE. Is -Condition (as Azure returns it) exactly Get-SIEngineQueueCondition -RoleId (white space not counted)? Without
       -RoleId (or for a role other than the Reader) the full condition is required -- a Reader's read-only text never passes
       for a role that can also write. The Contributor's may also be the full text: it names one action more, so it holds off no less. #>
    param([AllowNull()][AllowEmptyString()][string]$Condition, [string]$RoleId = '')
    $n = { param($s) ([string]$s -replace '\s+', '') }
    $have = & $n $Condition
    ($have -ceq (& $n (Get-SIEngineQueueCondition -RoleId $RoleId))) -or
    ("$RoleId".Trim() -ieq (Get-SIEngineQueueLimit).Roles.QueueContributor -and $have -ceq (& $n (Get-SIEngineQueueCondition)))
}

function Get-SIEngineQueueGiveCondition {
    <# PURE. The condition a NEW assignment of -RoleId (or -RoleName) to the engine identity gets from the start: SecurityInsight's own for the
       two account-wide queue roles, '' for every other role. #>
    param([string]$RoleId = '', [string]$RoleName = '')
    $c = Get-SIEngineQueueLimit
    $rid = "$RoleId".Trim().ToLowerInvariant()
    if (-not $rid) { $rid = switch ("$RoleName".Trim()) { 'Storage Queue Data Contributor' { $c.Roles.QueueContributor } 'Storage Queue Data Reader' { $c.Roles.Reader } default { '' } } }
    if ($rid -and @($c.Roles.Values) -contains $rid) { Get-SIEngineQueueCondition -RoleId $rid } else { '' }
}
