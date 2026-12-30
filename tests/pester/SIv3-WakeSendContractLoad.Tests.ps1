#Requires -Version 7.2
# SI-TestScope: PrivateRepo -- the queue start's contract is read the same however its file was loaded
<#
    SecurityInsight -- THE QUEUE START'S CONTRACT, HOWEVER IT IS LOADED (3.1.98 live at the internal install, every 5 minutes:
    "an update of SecurityInsight waits for the pipeline, but the updater could not be started (Cannot validate argument on
    parameter 'LimitSeconds'. The 0 argument is less than the minimum allowed range ...").
    The cause: the container's entry script runs the pipeline runner as its own script (& Invoke-SIJobFlowRun.ps1). When the
    entry's own scope already holds the functions of engine\_shared\SI-WakeSend.ps1 (it is loaded at the file scope of
    SI-UpdateNowSignal.ps1 and SI-DataPausedBuild.ps1), the runner's guarded load
        if (-not (Get-Command -Name Send-SIWakeRequest ...)) { . SI-WakeSend.ps1 }
    finds them and does not load the file again. Get-SIWakeSendContract returned $script:SIWakeSend -- and a function's $script:
    is the CALLER's script scope: in the runner that variable was never set, so the contract was $null and [int] made every time
    limit 0. What must hold:
      (1) loaded THE CONTAINER'S WAY (the file in the entry's scope, the runner started as its own script with ITS OWN guarded
          load line, taken from Invoke-SIJobFlowRun.ps1 as it is): HandOffSeconds 60 and NoteSeconds 15 in the runner, read by
          the runner's own expressions; the switch's SQL names its row;
      (2) loaded the plain way (nothing before the runner): the same values;
      (3) a time limit that cannot be read THROWS with its name -- never a 0;
      (4) no file reads the contract through $script:SIWakeSend any more.
    Each case in its own pwsh process: script scopes are real only there. NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:Flow = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine/flow/Invoke-SIJobFlowRun.ps1'))
    $script:WakeFile = Join-Path $script:SIRoot 'engine/_shared/SI-WakeSend.ps1'

    # the runner's own lines, as they are in Invoke-SIJobFlowRun.ps1 (never a copy that could drift from it)
    $script:FlowLoadLine = ([regex]::Match($script:Flow, '(?m)^if \(-not \(Get-Command -Name Send-SIWakeRequest -ErrorAction SilentlyContinue\)\) \{ \. \(Join-Path \$siRoot ''engine/_shared/SI-WakeSend\.ps1''\) \}\s*$')).Value.Trim()
    $script:FlowWithin = ([regex]::Match($script:Flow, '(?m)^\s*\$within = (.+?)\s*$')).Groups[1].Value
    $script:FlowNote = ([regex]::Match($script:Flow, '\$siDirectStart = \{.*?-LimitSeconds (\((?:\[int\]\(Get-SIWakeSendContract\)\.NoteSeconds|\(Get-SIWakeSendSeconds -Name NoteSeconds\))\))')).Groups[1].Value

    # -> the values the runner reads, from a pwsh process: -Preload = the container's entry script holds the file first
    $script:ReadInRunner = {
        param([bool]$Preload)
        $dir = Join-Path $TestDrive ([guid]::NewGuid().ToString('n')); $null = New-Item -ItemType Directory -Path $dir
        $runner = Join-Path $dir 'runner.ps1'; $entry = Join-Path $dir 'entry.ps1'
        $q = { param($s) "'" + ($s -replace "'", "''") + "'" }
        [IO.File]::WriteAllText($runner, (@(
            '$ErrorActionPreference = ''Stop'''
            ('$siRoot = {0}' -f (& $q $script:SIRoot))
            $script:FlowLoadLine
            '$o = [ordered]@{ Within = $null; Note = $null; Row = ''''; Error = '''' }'
            ('try {{ $o.Within = {0} }} catch {{ $o.Error += ''within: '' + $_.Exception.Message }}' -f $script:FlowWithin)
            ('try {{ $o.Note = {0} }} catch {{ $o.Error += '' note: '' + $_.Exception.Message }}' -f $script:FlowNote)
            'try { $o.Row = [string](Get-SIWakeSwitchSql) } catch { $o.Error += '' row: '' + $_.Exception.Message }'
            '''RESULT '' + ($o | ConvertTo-Json -Compress)'
        ) -join "`n"))
        [IO.File]::WriteAllText($entry, (@(
            '$ErrorActionPreference = ''Stop'''
            $(if ($Preload) { '. {0}' -f (& $q $script:WakeFile) })
            ('& {0}' -f (& $q $runner))
        ) -join "`n"))
        $out = @(& pwsh -NoProfile -NonInteractive -File $entry 2>&1 | ForEach-Object { "$_" })
        $line = @($out | Where-Object { $_ -like 'RESULT *' })[-1]
        if (-not $line) { throw ('the runner gave no result: {0}' -f ($out -join ' | ')) }
        $line.Substring(7) | ConvertFrom-Json
    }
}

Describe 'the queue start''s contract is the same however SI-WakeSend.ps1 was loaded (3.1.98 live: LimitSeconds 0)' -Tag 'none' {
    It 'the runner''s own lines are found in Invoke-SIJobFlowRun.ps1 (the guarded load, the hand-over limit, the note limit)' {
        $script:FlowLoadLine | Should -Not -BeNullOrEmpty
        $script:FlowWithin | Should -Match 'HandOffSeconds'
        $script:FlowNote | Should -Match 'NoteSeconds'
    }
    It 'THE CONTAINER''S WAY: the entry script holds the file, the runner''s guarded load skips it -- the runner still reads 60 and 15' {
        $r = & $script:ReadInRunner $true
        $r.Error | Should -BeNullOrEmpty
        [int]$r.Within | Should -Be 60
        [int]$r.Note | Should -Be 15
        $r.Row | Should -Match "Name = N'UpdaterWakeQueue'" -Because 'the switch reads its own row, never an empty name'
    }
    It 'the plain way: nothing before the runner, its own load -- the same 60 and 15' {
        $r = & $script:ReadInRunner $false
        $r.Error | Should -BeNullOrEmpty
        [int]$r.Within | Should -Be 60
        [int]$r.Note | Should -Be 15
        $r.Row | Should -Match "Name = N'UpdaterWakeQueue'"
    }
    It 'a time limit that cannot be read throws with its name -- never a 0 passed on' {
        . $script:WakeFile
        (Get-SIWakeSendSeconds -Name HandOffSeconds) | Should -Be 60
        (Get-SIWakeSendSeconds -Name NoteSeconds) | Should -Be 15
        (Get-SIWakeSendSeconds -Name StepTtlSeconds) | Should -Be 360
        function Get-SIWakeSendContract { $null }
        { Get-SIWakeSendSeconds -Name HandOffSeconds } | Should -Throw '*HandOffSeconds could not be read*'
        function Get-SIWakeSendContract { [ordered]@{ NoteSeconds = 0 } }
        { Get-SIWakeSendSeconds -Name NoteSeconds } | Should -Throw '*NoteSeconds could not be read*'
    }
    It 'no file reads the contract through $script:SIWakeSend, and no caller turns a missing limit into 0 with [int]' {
        $files = Get-ChildItem -Path (Join-Path $script:SIRoot 'engine'), (Join-Path $script:SIRoot 'container'), (Join-Path $script:SIRoot 'setup') -Recurse -Filter '*.ps1'
        $bad = @(foreach ($f in $files) {
            $t = [IO.File]::ReadAllText($f.FullName)
            if ($t -match '\$script:SIWakeSend\b') { '{0}: $script:SIWakeSend' -f $f.Name }
            if ($t -match '\[int\]\(Get-SIWakeSendContract\)\.') { '{0}: [int](Get-SIWakeSendContract)' -f $f.Name }
        })
        $bad | Should -BeNullOrEmpty
    }
}
