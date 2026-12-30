#Requires -Version 5.1
<#
    WORK IN LANES -- what the CI build (engine/data-model/SI-CiBuildLanes.ps1) and the Azure reads
    (engine/asset-profiling/discovery/SI-AzureReadLanes.ps1) share: how many lanes a setting asks for, the run's settings
    handed to a lane, and a lane's own runspace.

    A lane is a runspace of this process, never a child process. It loads SI's own files itself, so its caches, its database
    connection and its tokens are its own: a token that ends in a lane is renewed there, by the same code as in the main run.
    What is handed over: the global variables (the settings), each lane with its own copy of a table. NEVER handed over: a
    script block or a delegate (it belongs to the main runspace, which may be waiting for the lane: called there it would run
    on two threads at once), the caches that hold tokens, and the progress tickers (only the main run says progress).

    Lanes need PowerShell 7 (every v3 job). On Windows PowerShell 5.1 the answer is always one lane: the plain loop.
#>

function Get-SILaneSkipVars {
    # PowerShell's own variables, and $Error (a list each runspace writes)
    @('$', '^', '_', '?', 'args', 'input', 'PSItem', 'this', 'foreach', 'switch', 'Matches', 'MyInvocation', 'PSBoundParameters',
    'PSCmdlet', 'PSScriptRoot', 'PSCommandPath', 'ExecutionContext', 'Host', 'PID', 'PWD', 'HOME', 'ShellId', 'PSHOME', 'PSVersionTable', 'PSEdition',
    'IsWindows', 'IsLinux', 'IsMacOS', 'IsCoreCLR', 'Error', 'StackTrace', 'LASTEXITCODE', 'NestedPromptLevel', 'ConsoleFileName', 'EnabledExperimentalFeatures',
    'PSCulture', 'PSUICulture', 'true', 'false', 'null', 'PROFILE', 'ProgressPreference', 'ErrorActionPreference',
    # tables that hold tokens and connections: a lane makes its own
    'SI_LogIngestRunCache', 'SIRecordSqlConnections', 'SIManagedIdentityTokenCache')
}

function Get-SILaneSetting {
    <# PURE. What a lane setting asks for: 1 for off / false / no / 0 / 1; a number = that many; anything else (not set) = 0,
       the caller's own default. #>
    param([AllowNull()]$Setting)
    if ($null -eq $Setting) { return 0 }
    if ($Setting -is [bool]) { if ($Setting) { return 0 }; return 1 }
    $s = ([string]$Setting).Trim()
    if ($s -match '^(?i)(off|false|no|disabled?)$') { return 1 }
    $n = 0
    if ([int]::TryParse($s, [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return [Math]::Max(1, $n) }
    0
}

function Get-SILaneGlobals {
    <# The run's global variables a lane works with, as @{ Name; Value } (see the header for what stays behind). #>
    param([AllowEmptyCollection()][string[]]$Skip = @())
    $mine = @(Get-SILaneSkipVars)
    $ro = [System.Management.Automation.ScopedItemOptions]::ReadOnly -bor [System.Management.Automation.ScopedItemOptions]::Constant
    foreach ($v in @(Get-Variable -Scope Global)) {
        if (($mine -contains $v.Name) -or ($Skip -contains $v.Name) -or ($v.Options -band $ro) -or ($v.Name -match 'Ticker$')) { continue }
        $x = $v.Value
        if ($x -is [System.Management.Automation.PSObject]) { $x = $x.PSObject.BaseObject }
        if (($x -is [scriptblock]) -or ($x -is [System.Delegate])) { continue }
        [pscustomobject]@{ Name = $v.Name; Value = $v.Value }
    }
}

function New-SILane {
    <#
        One lane: its own runspace with the run's settings, running -Script (text) with -State until it ends. Answers
        @{ PowerShell; Runspace; Handle }. Throws when the runspace cannot be made.
    #>
    param([Parameter(Mandatory)][string]$Script, [Parameter(Mandatory)]$State, [int]$Number = 1, [AllowEmptyCollection()][object[]]$Globals = @())
    $rs = [runspacefactory]::CreateRunspace([initialsessionstate]::CreateDefault2())
    $ps = $null
    try {
        $rs.Open()
        foreach ($g in $Globals) {
            $val = $g.Value
            # its own table: two threads never write one
            if (($val -is [hashtable]) -and -not $val.IsSynchronized) { $val = $val.Clone() }
            try { $rs.SessionStateProxy.SetVariable([string]$g.Name, $val) } catch { }
        }
        $ps = [powershell]::Create()
        $ps.Runspace = $rs
        $null = $ps.AddScript($Script, $false).AddArgument($State).AddArgument($Number)
        return @{ PowerShell = $ps; Runspace = $rs; Handle = $ps.BeginInvoke() }
    } catch { if ($ps) { $ps.Dispose() }; $rs.Dispose(); throw }
}

function Close-SILanes {
    <# Ends lanes that were told to stop (their state's Cancel is set). Never throws and never waits for one that is still in a
       statement: a lane that has not ended is left to end by itself (disposing it now would wait for it). #>
    param([AllowEmptyCollection()][object[]]$Lanes = @(), [int]$WaitMs = 3000)
    $until = [datetime]::UtcNow.AddMilliseconds($WaitMs)
    foreach ($l in $Lanes) {
        if ($null -eq $l) { continue }
        try {
            $left = [int][Math]::Max(0, ($until - [datetime]::UtcNow).TotalMilliseconds)
            if ($l.Handle.AsyncWaitHandle.WaitOne($left)) {
                try { $null = $l.PowerShell.EndInvoke($l.Handle) } catch { }
                $l.PowerShell.Dispose(); $l.Runspace.Dispose()
            }
        } catch { }
    }
}

function Get-SILaneMemoryLoad {
    <# The share (0..1) of the memory this process may use that it holds now: the limit .NET sees (a container's memory limit).
       0 when it cannot be read. #>
    try {
        $limit = [double][System.GC]::GetGCMemoryInfo().TotalAvailableMemoryBytes
        if ($limit -le 0) { return 0.0 }
        [double][System.Diagnostics.Process]::GetCurrentProcess().WorkingSet64 / $limit
    } catch { 0.0 }
}
