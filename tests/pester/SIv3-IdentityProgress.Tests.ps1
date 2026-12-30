#Requires -Version 5.1
<#
    3.1.88 A COLLECTION ENGINE'S LONG LOOPS SHOW THEY ARE MOVING (Invardia fix request 2026-12-09: a large install's identity step
    ran about 4 hours with its workers logging their counts, while the heartbeat showed no progress for the step).

    What must hold (no database: the settings database is a stub that records each statement; a fake clock):
      - the engine's ONE ticker (engine\asset-profiling\shared\SI-EngineProgress.ps1) writes the step's progress record
        (cfg.StepProgress, the #1180 MERGE) "<engine>: <what> <done> of <total>" at most every 3 minutes AND only when the count
        moved; a new count (collect -> enrich) goes on with the same ticker and never writes closer than 3 minutes;
      - without a settings database / outside a job execution nothing is written and nothing fails; a write that fails is
        said ONCE as a warning and the run goes on; no ticker = nothing;
      - THE WIRING (asserted separately -- a green unit test never proves the code is reached): the engine run loads the file
        and starts the ticker; the discover / collect / enrich / classify loops step it with their own counts.
    NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\SI-StepPhase.ps1')
    . (Join-Path $script:Root 'engine\asset-profiling\shared\SI-EngineProgress.ps1')
    $script:T0 = [datetime]::SpecifyKind([datetime]'2026-12-09T08:00:00', [DateTimeKind]::Utc)
    function script:New-Db {
        $st = [pscustomobject]@{ Calls = New-Object System.Collections.Generic.List[object]; Fail = $false }
        $inv = { param($s, $p, $m) if ($st.Fail) { throw 'Login failed for user' }; $st.Calls.Add([pscustomobject]@{ Sql = [string]$s; P = $p; Mode = [string]$m }) }.GetNewClosure()
        $st | Add-Member -NotePropertyName Invoke -NotePropertyValue $inv
        $st
    }
    function script:Use-Run {
        # a job execution of the identity step with a settings database (the stub), the clock at -At
        param($Db)
        $env:CONTAINER_APP_JOB_EXECUTION_NAME = 'caj-si-identity-worker-abc12'
        $env:CONTAINER_APP_JOB_NAME = 'caj-si-identity-worker'
        $global:SI_EngineProgressInvoke = $Db.Invoke
        $global:SI_EngineProgressInvokeTried = $false
        $script:SIStepProgressWarned = $false
        $script:Clock = $script:T0
        $null = Start-SIEngineProgress -Engine 'identity' -Now { $script:Clock }
    }
    function script:Merges($Db) { @($Db.Calls | Where-Object { $_.Sql -match 'MERGE cfg\.StepProgress' }) }
}

AfterAll {
    Remove-Item Env:\CONTAINER_APP_JOB_EXECUTION_NAME -ErrorAction SilentlyContinue
    Remove-Item Env:\CONTAINER_APP_JOB_NAME -ErrorAction SilentlyContinue
    $global:SI_EngineProgressInvoke = $null; $global:SI_EngineProgressTicker = $null; $global:SI_EngineProgressInvokeTried = $false
}

Describe 'the ticker: the step''s progress record at most every 3 minutes, only when the count moved' -Tag 'none' {
    It 'nothing before 3 minutes; then ONE record with the engine, the count and the total; the same count again writes nothing' {
        $db = New-Db; Use-Run $db
        Step-SIEngineProgress -Unit 'collect objects' -Done 50 -Total 400 | Should -BeFalse -Because 'the run just started'
        (Merges $db).Count | Should -Be 0
        $script:Clock = $script:T0.AddMinutes(3).AddSeconds(1)
        Step-SIEngineProgress -Unit 'collect objects' -Done 100 -Total 400 | Should -BeTrue
        $m = Merges $db
        $m.Count | Should -Be 1
        $m[0].P['Phase'] | Should -Be 'identity: collect objects 100 of 400'
        $m[0].P['Done'] | Should -Be 100
        $m[0].P['Total'] | Should -Be 400
        $m[0].P['Execution'] | Should -Be 'caj-si-identity-worker-abc12'
        $m[0].P['Job'] | Should -Be 'caj-si-identity-worker' -Because 'the heartbeat reads a worker''s record by this name'
        $script:Clock = $script:T0.AddMinutes(10)
        Step-SIEngineProgress -Unit 'collect objects' -Done 100 -Total 400 | Should -BeFalse -Because 'a count that did not move is not progress'
        (Merges $db).Count | Should -Be 1
    }
    It 'a new count goes on with the same ticker: never closer than 3 minutes to the last word, then its own words' {
        $db = New-Db; Use-Run $db
        $script:Clock = $script:T0.AddMinutes(4)
        $null = Step-SIEngineProgress -Unit 'collect objects' -Done 400 -Total 400
        $script:Clock = $script:T0.AddMinutes(5)
        Step-SIEngineProgress -Unit 'enrich objects' -Done 50 -Total 400 | Should -BeFalse -Because 'one minute after the last word'
        $script:Clock = $script:T0.AddMinutes(7).AddSeconds(1)
        Step-SIEngineProgress -Unit 'enrich objects' -Done 150 -Total 400 | Should -BeTrue
        @((Merges $db) | ForEach-Object { $_.P['Phase'] }) | Should -Be @('identity: collect objects 400 of 400', 'identity: enrich objects 150 of 400')
    }
    It 'a count whose total is not known (discovery reads pages): the count alone' {
        $db = New-Db; Use-Run $db
        $script:Clock = $script:T0.AddMinutes(3).AddSeconds(5)
        $null = Step-SIEngineProgress -Unit 'discover records' -Done 12000
        (Merges $db)[0].P['Phase'] | Should -Be 'identity: discover records 12,000'
        (Merges $db)[0].P['Total'] | Should -Be ([DBNull]::Value)
    }
}

Describe 'it never fails the run, and writes nothing where it must not' {
    It 'no settings database (or outside a job execution): the ticker counts, nothing is written, nothing is said' {
        Remove-Item Env:\CONTAINER_APP_JOB_EXECUTION_NAME -ErrorAction SilentlyContinue
        $global:SI_EngineProgressInvoke = $null; $global:SI_EngineProgressInvokeTried = $false
        Get-SIEngineProgressInvoke | Should -BeNullOrEmpty -Because 'outside a job execution there is no seam'
        $script:Clock = $script:T0
        $t = Start-SIEngineProgress -Engine 'identity' -Now { $script:Clock }
        $t | Should -Not -BeNullOrEmpty
        $t.Invoke | Should -BeNullOrEmpty
        $script:Clock = $script:T0.AddMinutes(4)
        { Step-SIEngineProgress -Unit 'collect objects' -Done 10 -Total 20 } | Should -Not -Throw
        $t.Marks | Should -Be 0
    }
    It 'a write that fails: said ONCE as a warning, the loop goes on' {
        $db = New-Db; Use-Run $db; $db.Fail = $true
        Mock Write-Warning { }
        foreach ($i in 1..3) { $script:Clock = $script:T0.AddMinutes(4 * $i); { Step-SIEngineProgress -Unit 'collect objects' -Done (10 * $i) -Total 100 } | Should -Not -Throw }
        Should -Invoke Write-Warning -Times 1 -Exactly
        Should -Invoke Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -match 'step progress: not written to the database' }
    }
    It 'no ticker started (a stage file loaded on its own): nothing, $false' {
        $global:SI_EngineProgressTicker = $null
        Step-SIEngineProgress -Unit 'collect objects' -Done 5 -Total 9 | Should -BeFalse
    }
}

Describe 'THE WIRING: the engine run starts the ticker and its long loops step it' {
    BeforeAll {
        $script:Src = { param($rel) [IO.File]::ReadAllText((Join-Path $script:Root $rel)) }
    }
    It 'Invoke-SIEngineRun loads SI-EngineProgress.ps1 and starts the ticker before the stages (not for schema discovery)' {
        $run = & $script:Src 'engine\asset-profiling\Invoke-SIEngineRun.ps1'
        $run | Should -Match ([regex]::Escape(". (Join-Path `$siRoot 'engine\asset-profiling\shared\SI-EngineProgress.ps1')"))
        $start = $run.IndexOf("if (`$Engine -ne 'schema-discovery') { `$null = Start-SIEngineProgress -Engine `$Engine }")
        $start | Should -BeGreaterThan 0
        $start | Should -BeLessThan $run.IndexOf('foreach ($s in $stages) {') -Because 'the ticker exists before the first stage'
    }
    It 'the collect, enrich and classify loops step it with their counts, inside their progress line' {
        foreach ($c in @(@('Invoke-Collect.ps1', 'collect objects', '$totalToCollect'), @('Invoke-Enrich.ps1', 'enrich objects', '$totalToEnrich'), @('Invoke-Classify.ps1', 'classify objects', '$totalToClassify'))) {
            $s = & $script:Src ('engine\asset-profiling\stages\' + $c[0])
            $s | Should -Match ([regex]::Escape(("Step-SIEngineProgress -Unit '{0}' -Done `$progressIdx -Total {1}" -f $c[1], $c[2]))) -Because $c[0]
        }
    }
    It 'discovery steps it with the records streamed so far' {
        $s = & $script:Src 'engine\asset-profiling\shared\SI-DiscoverStream.ps1'
        $s | Should -Match ([regex]::Escape("Step-SIEngineProgress -Unit 'discover records' -Done ([long]`$Stream.RawRows)"))
    }
}
