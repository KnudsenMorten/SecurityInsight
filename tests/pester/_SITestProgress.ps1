#Requires -Version 5.1
<#
    framework TEST-PROGRESS-1 (Invardia 2026-11-29): a test that runs long prints a progress line at least every 30 seconds --
    the runner stops a run that is silent for 5 minutes, and a silent suite cannot be told from a hung one.

    Start-SITestProgress -Suite <name> (from a suite's BeforeAll) starts ONE background thread for the process that writes
    "  [progress] <suite> running, <n> s" to the console every -EverySeconds (30), also while the suite's own thread waits on SQL
    Server or builds in a BeforeAll -- the line goes straight to the process's console, never through the suite's pipeline. A
    second call (the next suite in the same process) names the new suite and keeps the one thread. Stop-SITestProgress ends it.
    The line says only that the suite is alive; the suite's own results decide pass or fail. PS 5.1 and 7. No module.
#>

function Start-SITestProgress {
    param([Parameter(Mandatory)][string]$Suite, [ValidateRange(5, 30)][int]$EverySeconds = 30)
    if (-not $global:SITestProgress) {
        $state = [hashtable]::Synchronized(@{ Suite = $Suite; Since = [datetime]::UtcNow; Every = $EverySeconds; Stop = $false })
        $ps = [powershell]::Create()
        [void]$ps.AddScript({
            param($s)
            while (-not $s.Stop) {
                for ($i = 0; $i -lt [int]$s.Every -and -not $s.Stop; $i++) { Start-Sleep -Seconds 1 }
                if ($s.Stop) { break }
                try { [Console]::Out.WriteLine(('  [progress] {0} running, {1:0} s' -f $s.Suite, ([datetime]::UtcNow - [datetime]$s.Since).TotalSeconds)); [Console]::Out.Flush() } catch { }
            }
        }).AddArgument($state)
        $global:SITestProgress = [pscustomobject]@{ State = $state; Shell = $ps; Handle = $ps.BeginInvoke() }
    } else {
        $global:SITestProgress.State.Suite = $Suite; $global:SITestProgress.State.Since = [datetime]::UtcNow
    }
}

function Stop-SITestProgress {
    if (-not $global:SITestProgress) { return }
    try { $global:SITestProgress.State.Stop = $true; [void]$global:SITestProgress.Shell.EndInvoke($global:SITestProgress.Handle); $global:SITestProgress.Shell.Dispose() } catch { }
    $global:SITestProgress = $null
}
