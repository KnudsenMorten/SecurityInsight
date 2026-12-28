#Requires -Version 5.1
<#
    TEST DOUBLES for the pipeline runner's stores (DATA-SI3-B004/B007). The shipped runner keeps its run record, lock and
    queue ONLY in the settings database (cfg.FlowRun / cfg.PipelineLock / cfg.PipelineQueue); the file-backed stores below
    were its VM route and are no longer shipped. Suites that drive the runner's logic without a database dot-source this
    file after engine\_shared\SI-JobFlow.ps1 / SI-Pipeline.ps1. Never loaded by shipped code.
#>

function New-SIJobFlowFileStore {
    <# The run record as a JSON file (a test double). Methods Load() / Save($State) / Cancelled($FlowRunId). #>
    param([Parameter(Mandatory)][string]$Path)
    New-SIJobFlowSeams -Fields @{ Path = $Path } -Methods @{
        Load = { if (Test-Path -LiteralPath $this.Path) { ConvertFrom-SIJobFlowRunJson -Json ([IO.File]::ReadAllText($this.Path)) } else { $null } }
        Cancelled = { param($FlowRunId) $s = $null; try { $s = $this.Load() } catch { $s = $null }; Get-SIJobFlowCancelledOf -Stored $s -FlowRunId $FlowRunId }
        # #945: the wake-up check's close of one step (only while it is Running with that execution, in a run not ended)
        CloseOpenStep = { param($FlowRunId, $Close) $s = $this.Load(); if (Set-SIJobFlowStepClosed -State $s -FlowRunId $FlowRunId -Close $Close) { $this.Save($s); 1 } else { 0 } }
        StepRow = { param($FlowRunId, $Order) Get-SIJobFlowStepRowOf -State $this.Load() -FlowRunId $FlowRunId -Order $Order }
        Save = {
            param($State)
            # #700: a run cancelled in the file stays cancelled (a live runner's later save does not undo it)
            $old = $null; try { $old = $this.Load() } catch { $old = $null }
            if ([string]$State.State -ne 'Cancelled') { $null = Copy-SIJobFlowCancelled -Stored $old -State $State }
            $dir = Split-Path -Parent $this.Path
            if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
            $tmp = $this.Path + '.tmp'
            # #945: a step the wake-up check closed is never written back to Running with the same execution
            [IO.File]::WriteAllText($tmp, (Get-SIJobFlowSaveJson -State $State -Stored $old), (New-Object System.Text.UTF8Encoding($false)))
            Move-Item -LiteralPath $tmp -Destination $this.Path -Force
        }
    }
}

function New-SIPipelineFileDocs {
    <# The document seam over a folder (a test double). CreateNew is atomic (FileMode.CreateNew). #>
    param([Parameter(Mandatory)][string]$Folder)
    New-SIJobFlowSeams -Fields @{ Folder = $Folder } -Methods @{
        Path = { param($Name) if (-not (Test-Path -LiteralPath $this.Folder)) { New-Item -ItemType Directory -Path $this.Folder -Force | Out-Null }; Join-Path $this.Folder $Name }
        Read = { param($Name) $p = $this.Path($Name); if (Test-Path -LiteralPath $p) { try { [IO.File]::ReadAllText($p) } catch { $null } } else { $null } }
        Write = { param($Name, $Text) $p = $this.Path($Name); $tmp = $p + '.' + [guid]::NewGuid().ToString('n') + '.tmp'; [IO.File]::WriteAllText($tmp, [string]$Text, (New-Object System.Text.UTF8Encoding($false))); Move-Item -LiteralPath $tmp -Destination $p -Force }
        CreateNew = {
            param($Name, $Text)
            $p = $this.Path($Name)
            try {
                $fs = [IO.File]::Open($p, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                try { $b = (New-Object System.Text.UTF8Encoding($false)).GetBytes([string]$Text); $fs.Write($b, 0, $b.Length) } finally { $fs.Dispose() }
                $true
            } catch { $false }
        }
        Delete = { param($Name) $p = $this.Path($Name); if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } }
    }
}

