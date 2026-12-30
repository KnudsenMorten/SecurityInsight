#Requires -Version 5.1
<#
    SecurityInsight -- WHAT A FAILED RUN REPORT CARRIES (owner 2026-10-10: "fix issues from si telemetry"; Invardia saw most
    SI failed-run reports as ErrorClass 'unknown' with only the pipeline's summary, "Daily pipeline . failed; 1 failed, 7
    skipped, 4 success", and si-trend reports with no text at all).

    What must hold:
      - the pipeline's report (si-flow) NAMES the failed step and carries THAT step's error class and first error lines --
        read from the step's own run log -- not the summary line; the summary stays after the step's words;
      - a run with no error text never sends an empty text: it falls back to the run's last log lines (their first error
        lines); a caught exception without a message says its type;
      - secrets in those lines are redacted (the uplink's own redaction) before they leave;
      - the failed report carries the run-health Link when the install knows its web app.
    Offline; every post is a stub. PS 5.1 and 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-JobFlow.ps1')
    $script:Id = [pscustomobject]@{ Mode = 'identified'; Endpoint = 'https://uplink.test'; AccessCode = ('inv-TESTKEY-' + '0123456789'); Edition = 'pro'; LicenceState = 'valid'
                                    Version = '3.0.0'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; InstallId = ''; TenantId = '11111111-2222-3333-4444-555555555555'; StateDirectory = $TestDrive
                                    Endpoints = @([pscustomobject]@{ kind = 'webapp'; url = 'https://si.contoso.example' }) }
    function script:New-Capture { $l = New-Object System.Collections.Generic.List[object]; [pscustomobject]@{ List = $l; Transport = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $l.Add($Record); [pscustomobject]@{ Status = 'ok' } }.GetNewClosure() } }
    $script:Now = [datetime]'2026-10-10T19:30:00Z'
    # a heartbeat is not due (sent today) -- the run report is the only record
    Set-SITelemetryLastHeartbeat -StateDirectory $TestDrive -NowUtc $script:Now
    $script:IdentityLog = @(
        '**********************', 'PowerShell transcript start', 'Start time: 20261010192000', '**********************',
        '[INFO] identity: signing in as the job''s managed identity',
        '[INFO] identity: 1.234 users read',
        '[ERROR] identity: Graph refused /users?$select=signInActivity: Response status code does not indicate success: 403 (Forbidden). Authorization_RequestDenied',
        'at Invoke-SIGraph, /app/engine/_shared/SI-AzRest.ps1: line 210',
        '**********************', 'PowerShell transcript end', 'End time: 20261010192500', '**********************')
}

AfterAll { $global:SI_TelemetryHalted = $null; $global:SI_TelemetryWarned = $null; $global:SI_TelemetryContext = $null; $global:SI_Telemetry_Enabled = $null }

Describe 'the failed step of the pipeline' -Tag 'none' {
    BeforeEach { $global:SI_TelemetryHalted = $false; $global:SI_TelemetryWarned = $false; $global:SI_Telemetry_Enabled = $null }
    It 'the step''s own run log gives its class and first error lines (Get-SIJobFlowStepFailure)' {
        $step = [pscustomobject]@{ Job = 'identity'; State = 'Failed'; ErrorClass = 'job-failed'; Error = 'the execution ended failed' }
        $f = Get-SIJobFlowStepFailure -Step $step -LogLines $script:IdentityLog
        $f.Step | Should -Be 'identity'
        $f.ErrorClass | Should -Be 'graph-403'
        $f.Text | Should -Match '^\[ERROR\] identity: Graph refused'
        $f.Text | Should -Not -Match 'transcript start|1\.234 users read'
        # no run log: the step's recorded error; a step timeout without a better class is platform-timeout
        (Get-SIJobFlowStepFailure -Step ([pscustomobject]@{ Job = 'ptc'; State = 'TimedOut'; ErrorClass = 'timeout'; Error = 'still running after 180 minutes (the step''s timeout)' }) -LogLines $null).ErrorClass | Should -Be 'platform-timeout'
        (Get-SIJobFlowStepFailure -Step ([pscustomobject]@{ Job = 'endpoint'; State = 'Failed'; ErrorClass = 'throttled'; Error = 'x' }) -LogLines $null).ErrorClass | Should -Be 'throttled'
    }
    It 'the pipeline report names the step and carries ITS class + lines (not the summary), with the Link' {
        $c = New-Capture
        $rc = [pscustomobject]@{ Engine = 'flow'; ShardIndex = 0; StartedAt = $script:Now.AddMinutes(-20); FailedStep = 'identity'
                                 FailedStepError = (Get-SIErrorLines -Lines $script:IdentityLog); FailedStepErrorClass = 'graph-403' }
        $r = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'error' -ErrorMessage 'Daily pipeline · failed; 1 failed, 7 skipped, 4 success' -Context $script:Id -Transport $c.Transport -Now $script:Now
        $r.Status | Should -Be 'ok'
        $run = @($c.List | Where-Object { $_.Kind -eq 'run' })[0]
        $run.Job | Should -Be 'si-flow'
        $run.FailedStep | Should -Be 'identity'
        $run.ErrorClass | Should -Be 'graph-403'
        $run.ErrorText | Should -Match '^\[ERROR\] identity: Graph refused'
        $run.ErrorText | Should -Match '1 failed, 7 skipped'   # the summary kept AFTER the step's words
        $run.FixKind | Should -Be 'customer-config'
        $run.Link | Should -Match '^https://si\.contoso\.example'
    }
    It 'a step class the store does not know is re-derived from the step''s words, never "unknown" for a recognisable error' {
        $c = New-Capture
        $rc = [pscustomobject]@{ Engine = 'flow'; ShardIndex = 0; StartedAt = $script:Now.AddMinutes(-20); FailedStep = 'verification'
                                 FailedStepError = "Login failed for user '<token-identified principal>'."; FailedStepErrorClass = 'job-failed' }
        $null = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'error' -ErrorMessage 'Daily pipeline · failed' -Context $script:Id -Transport $c.Transport -Now $script:Now
        @($c.List | Where-Object { $_.Kind -eq 'run' })[0].ErrorClass | Should -Be 'sql-login'
    }
}

Describe '3.1.83: a step failure with its own code (si-flow-1208 / 1209 / 1210), never unknown without a code' {
    BeforeAll {
        $script:Wake = 'the execution ended failed at 2026-12-05 06:10Z; noticed by the pipeline''s wake-up at 2026-12-05 06:40Z (its runner had not closed the step)'
        function script:New-FailedStep([string]$Job = 'caj-si-asset-correlation', [string]$State = 'Failed', [string]$Class = 'job-failed', [string]$Err = 'the execution ended failed') {
            [pscustomobject]@{ Job = $Job; State = $State; ErrorClass = $Class; Error = $Err }
        }
        # the runner's own wiring (Invoke-SIJobFlowRun.ps1, after Get-SIJobFlowStepFailure), applied to a run context
        function script:New-StepRunContext($Fail) {
            $rc = [pscustomobject]@{ Engine = 'flow'; ShardIndex = 0; StartedAt = $script:Now.AddMinutes(-20); FailedStep = $Fail.Step }
            $rc | Add-Member -NotePropertyName FailedStepError -NotePropertyValue ([string]$Fail.Text) -Force
            $rc | Add-Member -NotePropertyName FailedStepErrorClass -NotePropertyValue ([string]$Fail.ErrorClass) -Force
            if ($Fail.PSObject.Properties['Code'] -and "$($Fail.Code)".Trim()) { $rc | Add-Member -NotePropertyName FailureCode -NotePropertyValue ([string]$Fail.Code) -Force }
            $rc
        }
        function script:Send-StepRun($Fail, [string]$Mode = 'identified') {
            $global:SI_TelemetryHalted = $false; $global:SI_TelemetryWarned = $false; $global:SI_Telemetry_Enabled = $null; $global:SI_RunNoteCodes = $null
            $ctx = $script:Id
            if ($Mode -eq 'anonymous') {
                $ctx = [pscustomobject]@{ Mode = 'anonymous'; Endpoint = 'https://uplink.test'; AccessCode = 'invardia-community-telemetry-v1'; Edition = 'community'; LicenceState = 'none'
                                          Version = '3.0.0'; Hosting = 'container'; RuntimeIdentity = 'mi-container'; InstallId = '0f3c9a2e-5b7d-4c1a-9e8f-1a2b3c4d5e6f'; TenantId = ''; StateDirectory = $TestDrive; Endpoints = @() }
            }
            $c = New-Capture
            $null = Send-SITelemetryRunEnd -RunContext (New-StepRunContext $Fail) -ExitReason 'error' -ErrorMessage 'Daily pipeline · failed; 1 failed, 7 skipped, 4 success' -Context $ctx -Transport $c.Transport -Now $script:Now -NoHeartbeat
            @($c.List | Where-Object { $_.Kind -eq 'run' })[0]
        }
    }
    It 'no run log -> step-unclassified, si-flow-1208' {
        $f = Get-SIJobFlowStepFailure -Step (New-FailedStep) -LogLines $null
        $f.ErrorClass | Should -Be 'step-unclassified'
        $f.Code | Should -Be 'si-flow-1208'
        $f.Step | Should -Be 'asset-correlation'
    }
    It 'a run log with no error line -> step-unclassified, si-flow-1208' {
        $log = @('**********************', 'PowerShell transcript start', '[INFO] asset-correlation: reading 1.234 devices', '[INFO] asset-correlation: building the CI rows', '**********************')
        $f = Get-SIJobFlowStepFailure -Step (New-FailedStep) -LogLines $log
        $f.ErrorClass | Should -Be 'step-unclassified'
        $f.Code | Should -Be 'si-flow-1208'
    }
    It 'the wake-up''s "ended failed at ... noticed by" record -> step-unclassified, si-flow-1208' {
        $f = Get-SIJobFlowStepFailure -Step (New-FailedStep -Err $script:Wake) -LogLines $null
        $f.ErrorClass | Should -Be 'step-unclassified'
        $f.Code | Should -Be 'si-flow-1208'
        $f.Text | Should -Match 'noticed by the pipeline''s wake-up'
    }
    It 'an OutOfMemoryException in the step''s log -> out-of-memory, si-flow-1209' {
        $log = @('[INFO] asset-correlation: building the CI rows', '[ERROR] asset-correlation: Exception of type ''System.OutOfMemoryException'' was thrown.', 'at Build-SICiRows, /app/engine/asset-correlation/x.ps1: line 88')
        $f = Get-SIJobFlowStepFailure -Step (New-FailedStep) -LogLines $log
        $f.ErrorClass | Should -Be 'out-of-memory'
        $f.Code | Should -Be 'si-flow-1209'
    }
    It 'a container that never started, also not after the retries -> platform-5xx, si-flow-1210' {
        $st = New-FailedStep -Class 'never-started' -Err (Get-SIJobFlowRetryText -Kind gave-up -Attempts 3)
        $f = Get-SIJobFlowStepFailure -Step $st -LogLines $null
        $f.ErrorClass | Should -Be 'platform-5xx'
        $f.Code | Should -Be 'si-flow-1210'
    }
    It 'unchanged: a step whose log names a known class (graph-403), a cancelled step, a timeout, a throttled step -- no code' {
        $g = Get-SIJobFlowStepFailure -Step (New-FailedStep -Job 'identity') -LogLines $script:IdentityLog
        $g.ErrorClass | Should -Be 'graph-403'; $g.Code | Should -Be ''
        $x = Get-SIJobFlowStepFailure -Step (New-FailedStep -Job 'caj-si-ptc' -State 'Interrupted' -Class 'cancelled' -Err 'stopped: the run was cancelled by admin@contoso.com: test') -LogLines @('[ERROR] something in the log')
        $x.Code | Should -Be ''; $x.ErrorClass | Should -Not -Be 'step-unclassified'
        $x.Text | Should -Be 'stopped: the run was cancelled by admin@contoso.com: test'
        $t = Get-SIJobFlowStepFailure -Step (New-FailedStep -Job 'ptc' -State 'TimedOut' -Class 'timeout' -Err 'still running after 180 minutes (the step''s timeout)') -LogLines $null
        $t.ErrorClass | Should -Be 'platform-timeout'; $t.Code | Should -Be ''
        $h = Get-SIJobFlowStepFailure -Step (New-FailedStep -Job 'endpoint' -Class 'throttled' -Err 'x') -LogLines $null
        $h.ErrorClass | Should -Be 'throttled'; $h.Code | Should -Be ''
        # a step with no recorded class and no words stays unknown here: only a failed JOB is step-unclassified (path g open)
        (Get-SIJobFlowStepFailure -Step (New-FailedStep -Class '' -Err '') -LogLines $null).Code | Should -Be ''
    }
    It 'end to end: the run record carries ErrorClass step-unclassified (product-defect) and exactly ONE item si-flow-1208' {
        $run = Send-StepRun (Get-SIJobFlowStepFailure -Step (New-FailedStep -Err $script:Wake) -LogLines $null)
        $run.Job | Should -Be 'si-flow'
        $run.FailedStep | Should -Be 'asset-correlation'
        $run.ErrorClass | Should -Be 'step-unclassified' -Because 'never dropped back to unknown on the way out'
        $run.FixKind | Should -Be 'product-defect'
        @($run.Reports | Where-Object { $_ }).Count | Should -Be 1
        @($run.Reports)[0].Code | Should -Be 'si-flow-1208'
        @($run.Reports)[0].CauseClass | Should -Be 'unclassified'
        @($run.Reports)[0].Report | Should -Be 'flow-asset-correlation'
    }
    It 'end to end, anonymous (Community): the same class and ONE item si-flow-1208 -- no text, no Detail' {
        $run = Send-StepRun (Get-SIJobFlowStepFailure -Step (New-FailedStep) -LogLines $null) -Mode 'anonymous'
        $run.ErrorClass | Should -Be 'step-unclassified'
        $run.PSObject.Properties['ErrorText'] | Should -BeNullOrEmpty
        @($run.Reports | Where-Object { $_ }).Count | Should -Be 1
        @($run.Reports)[0].Code | Should -Be 'si-flow-1208'
        @($run.Reports)[0].PSObject.Properties['Detail'] | Should -BeNullOrEmpty
    }
    It 'end to end: out of memory -> out-of-memory + ONE item si-flow-1209; never started -> platform-5xx + ONE item si-flow-1210' {
        $oom = Send-StepRun (Get-SIJobFlowStepFailure -Step (New-FailedStep) -LogLines @('[ERROR] asset-correlation: Exception of type ''System.OutOfMemoryException'' was thrown.'))
        $oom.ErrorClass | Should -Be 'too-large' -Because '#1743 (1): on the wire too-large is Azure''s out of memory (SI keeps out-of-memory inside)'
        @($oom.Reports | ForEach-Object Code) | Should -Be @('si-flow-1209')
        $ns = Send-StepRun (Get-SIJobFlowStepFailure -Step (New-FailedStep -Class 'never-started' -Err (Get-SIJobFlowRetryText -Kind gave-up -Attempts 3)) -LogLines $null)
        $ns.ErrorClass | Should -Be 'platform-5xx'
        @($ns.Reports | ForEach-Object Code) | Should -Be @('si-flow-1210')
        @($ns.Reports)[0].CauseClass | Should -Be 'platform-5xx' -Because 'Invardia reads the item''s class for a fix request and lists platform-5xx as not a defect'
        @($ns.Reports)[0].Action | Should -Be 'support'
    }
    It 'review round 1: the step''s item carries the STEP''s own words as Detail, never the pipeline''s summary line' {
        $run = Send-StepRun (Get-SIJobFlowStepFailure -Step (New-FailedStep -Err $script:Wake) -LogLines $null)
        @($run.Reports)[0].Detail | Should -Match 'noticed by the pipeline''s wake-up'
        @($run.Reports)[0].Detail | Should -Not -Match 'Daily pipeline' -Because 'Invardia splits the unclassified fix requests by Detail'
        $oom = Send-StepRun (Get-SIJobFlowStepFailure -Step (New-FailedStep) -LogLines @('[ERROR] asset-correlation: Exception of type ''System.OutOfMemoryException'' was thrown.'))
        @($oom.Reports)[0].Detail | Should -Match '^\[ERROR\] asset-correlation: Exception of type'
    }
    It 'review round 2: a step that ran until its job''s own run limit is platform-timeout with its OWN code si-flow-1220 (too-large, a fix request), never si-flow-1208' {
        $err = 'the execution ended failed after 239 minutes -- it ran until its job''s own run limit (240 minutes). Every update gives every step''s job the longest run limit Azure takes'
        $f = Get-SIJobFlowStepFailure -Step (New-FailedStep -Err $err) -LogLines $null
        $f.ErrorClass | Should -Be 'platform-timeout'
        $f.Code | Should -Be 'si-flow-1220'
        $f2 = Get-SIJobFlowStepFailure -Step (New-FailedStep -Err $err) -LogLines @('[INFO] asset-correlation: building the CI rows')
        $f2.ErrorClass | Should -Be 'platform-timeout' -Because 'a log with no error line leaves the record''s words to decide'
        $f2.Code | Should -Be 'si-flow-1220'
        # the self-healing's second stop (step class timeout) is the same code
        $again = Get-SIJobFlowStepFailure -Step (New-FailedStep -State 'Failed' -Class 'timeout' -Err 'caj-si-identity was stopped at its run limit again (7 days), after the limit was raised and the step was started again once in this run -- it is not started a third time') -LogLines $null
        $again.ErrorClass | Should -Be 'platform-timeout'; $again.Code | Should -Be 'si-flow-1220'
        $run = Send-StepRun $f
        $run.ErrorClass | Should -Be 'job-time-limit' -Because '#1743 (1): on the wire (SI keeps platform-timeout inside)'
        @($run.Reports | ForEach-Object Code) | Should -Be @('si-flow-1220')
        @($run.Reports)[0].CauseClass | Should -Be 'job-time-limit'
    }
    It 'path g for a step (switch ON): a step whose log names graph-403 carries the generic permission code si-flow-1211 (one item); switch OFF: none' {
        $c = Get-SIUplinkCausesContract; $was = $c.SendRunGenericCodes
        $c.SendRunGenericCodes = $false
        try { @((Send-StepRun (Get-SIJobFlowStepFailure -Step (New-FailedStep -Job 'identity') -LogLines $script:IdentityLog)).Reports | Where-Object { $_ }).Count | Should -Be 0 -Because 'R1: the kill switch off' } finally { $c.SendRunGenericCodes = $was }
        (Get-SIUplinkCausesContract).SendRunGenericCodes | Should -BeTrue -Because '#1624: ON by default'
        $c.SendRunGenericCodes = $true
        try {
            $run = Send-StepRun (Get-SIJobFlowStepFailure -Step (New-FailedStep -Job 'identity') -LogLines $script:IdentityLog)
            $run.ErrorClass | Should -Be 'graph-403'
            @($run.Reports | ForEach-Object Code) | Should -Be @('si-flow-1211')
            @($run.Reports)[0].Detail | Should -Match 'Graph refused'
        } finally { $c.SendRunGenericCodes = $was }
    }
    It '3.1.83 live case: Risk Analysis Detailed died at its mail pre-flight -> the run report carries class config-missing and code si-mail-1105 (customer), never unknown' {
        $log = @('[INFO] risk-analysis: starting (Detailed)',
                 '[ERROR] risk-analysis: MAIL PRE-FLIGHT FAILED -- $global:Report_SendMail is true and SI_Mail_Mode is sharedMailbox, but: no shared mailbox is configured (SI_Mail_From) -- run setup\Set-SIMail.ps1 or Settings > E-mail > Set up mail.')
        $f = Get-SIJobFlowStepFailure -Step (New-FailedStep -Job 'caj-si-risk-analysis-detailed') -LogLines $log
        $f.ErrorClass | Should -Be 'config-missing'
        $sc = Get-SIJobFlowStepCode -Step (New-FailedStep -Job 'caj-si-risk-analysis-detailed') -LogLines $log
        $sc.Code | Should -Be 'si-mail-1105'; $sc.Class | Should -Be 'customer-config'
        $run = Send-StepRun $f
        $run.FailedStep | Should -Be 'risk-analysis-detailed'
        $run.ErrorClass | Should -Be 'config-missing'
        $run.FixKind | Should -Be 'customer-config'
        $run.ErrorText | Should -Match '^si-mail-1105: ' -Because 'the code reaches the fix request too: first in the text'
        @($run.Reports | ForEach-Object Code) | Should -Be @('si-mail-1105')
        @($run.Reports)[0].CauseClass | Should -Be 'customer-config'
        @($run.Reports)[0].Action | Should -Be 'customer'
        # the step code is the run report's: the same for the other step failures
        (Get-SIJobFlowStepCode -Step (New-FailedStep) -LogLines $null).Code | Should -Be 'si-flow-1208'
        (Get-SIJobFlowStepCode -Step (New-FailedStep -Job 'identity') -LogLines $script:IdentityLog).Code | Should -Be 'si-flow-1211' -Because '#1624: graph-403 has no code of its own, so the generic code (on by default)'
    }
    It 'the heartbeat''s step code is the run report''s: the SAME failed step through both paths -> <Want>' -ForEach @(
        @{ Want = 'si-flow-1208'; Job = 'caj-si-asset-correlation'; Cls = 'job-failed'; Err = 'the execution ended failed'; Log = $null }
        @{ Want = 'si-flow-1209'; Job = 'caj-si-asset-correlation'; Cls = 'job-failed'; Err = 'the execution ended failed'; Log = @('[ERROR] asset-correlation: Exception of type ''System.OutOfMemoryException'' was thrown.') }
        @{ Want = 'si-flow-1210'; Job = 'caj-si-endpoint'; Cls = 'never-started'; Err = 'the step''s container did not start (an Azure platform problem), also not when it was started again (2 attempts) -- see the job''s executions in Operations > Jobs'; Log = $null }
        @{ Want = 'si-flow-1220'; Job = 'caj-si-identity'; Cls = 'job-failed'; Err = 'the execution ended failed after 239 minutes -- it ran until its job''s own run limit (240 minutes). Every update gives every step''s job the longest run limit Azure takes'; Log = $null }
        @{ Want = 'si-mail-1105'; Job = 'caj-si-risk-analysis-detailed'; Cls = 'job-failed'; Err = 'the execution ended failed'; Log = @('[ERROR] risk-analysis: MAIL PRE-FLIGHT FAILED -- $global:Report_SendMail is true and SI_Mail_Mode is sharedMailbox, but: no shared mailbox is configured (SI_Mail_From).') }
    ) {
        $st = New-FailedStep -Job $Job -Class $Cls -Err $Err
        # the run report's path: the runner's step failure (Invoke-SIJobFlowRun.ps1 wiring) -> Send-SITelemetryRunEnd's code order
        $run = Send-StepRun (Get-SIJobFlowStepFailure -Step $st -LogLines $Log)
        $reportCode = [string](@($run.Reports | Where-Object { $_ })[0].Code)
        # the heartbeat's path
        $sc = Get-SIJobFlowStepCode -Step $st -LogLines $Log
        $sc.Code | Should -BeExactly $Want
        $reportCode | Should -BeExactly $sc.Code -Because 'the heartbeat step carries the run report''s own code'
        @($run.Reports)[0].CauseClass | Should -BeExactly $sc.Class
    }
    It 'with no start again (SI_FLOW_START_RETRIES = 0, one attempt) the gave-up text claims no second start; it is still si-flow-1210' {
        $t1 = Get-SIJobFlowRetryText -Kind gave-up -Attempts 1
        $t1 | Should -Not -Match 'started again \('
        $t1 | Should -Match 'not started again in this run'
        Get-SIJobFlowRetryText -Kind gave-up -Attempts 2 | Should -Match 'also not when it was started again \(2 attempts\)'
        (Get-SIJobFlowStepFailure -Step (New-FailedStep -Class 'never-started' -Err $t1) -LogLines $null).Code | Should -Be 'si-flow-1210'
    }
    It 'the runner wires the code: FailureCode goes on the run context from the step''s Code (Invoke-SIJobFlowRun.ps1)' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $m = [regex]::Match($src, '(?s)\$pipeFail = Get-SIJobFlowStepFailure -Step \$pipeBad\[0\].*?\$pipeStepLine = ')
        $m.Success | Should -BeTrue
        $m.Value | Should -Match ([regex]::Escape('$pipeFail.PSObject.Properties[''Code'']'))
        $m.Value | Should -Match ([regex]::Escape('$pipeCtx | Add-Member -NotePropertyName FailureCode -NotePropertyValue ([string]$pipeFail.Code) -Force'))
    }
}

Describe 'never an empty text' {
    BeforeEach { $global:SI_TelemetryHalted = $false; $global:SI_TelemetryWarned = $false; $global:SI_Telemetry_Enabled = $null }
    It 'an empty error text falls back to the run''s last log lines (its first error lines)' {
        $log = Join-Path $TestDrive 'asset-trend_container_20261010T192000Z.log'
        [IO.File]::WriteAllLines($log, [string[]]@('[INFO] trend: reading', '[INFO] trend: 12 rows', 'Exception calling "Post" with "1" argument(s): "The remote server returned an error: (503) Server Unavailable."', '[INFO] trend: done'))
        $saved = $global:SI_TranscriptPath
        try {
            $global:SI_TranscriptPath = $log
            $c = New-Capture
            $rc = [pscustomobject]@{ Engine = 'asset-trend'; ShardIndex = 0; StartedAt = $script:Now.AddMinutes(-2) }
            $null = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'error' -ErrorMessage '' -Context $script:Id -Transport $c.Transport -Now $script:Now
            $run = @($c.List | Where-Object { $_.Kind -eq 'run' })[0]
            $run.Job | Should -Be 'si-trend'
            $run.ErrorText | Should -Match '503'
            $run.ErrorText | Should -Not -Match 'reading'
            $run.ErrorClass | Should -Be 'platform-5xx'
        } finally { $global:SI_TranscriptPath = $saved }
    }
    It 'no log either: a sentence that says so, never an empty text; an exception without a message names its type' {
        $saved = $global:SI_TranscriptPath
        try {
            $global:SI_TranscriptPath = $null
            $d = Resolve-SITelemetryFailureDetail -RunContext ([pscustomobject]@{ Engine = 'asset-trend' }) -ErrorMessage '' -ExitReason 'error' -LogLines @()
            $d.Text | Should -BeNullOrEmpty
            $c = New-Capture
            $null = Send-SITelemetryRunEnd -RunContext ([pscustomobject]@{ Engine = 'asset-trend'; ShardIndex = 0 }) -ExitReason 'error' -ErrorMessage '' -Context $script:Id -Transport $c.Transport -Now $script:Now
            @($c.List | Where-Object { $_.Kind -eq 'run' })[0].ErrorText | Should -Match 'without an error message'
        } finally { $global:SI_TranscriptPath = $saved }
        try { throw [System.InvalidOperationException]::new('') } catch { $s = Get-SIErrorRecordSummary -ErrorRecord $_ }
        $s | Should -Match 'System.InvalidOperationException'
        Get-SIErrorRecordSummary -ErrorRecord ([System.Exception]::new('boom')) | Should -Be 'boom'
    }
}

Describe 'secrets never leave' {
    BeforeEach { $global:SI_TelemetryHalted = $false; $global:SI_TelemetryWarned = $false; $global:SI_Telemetry_Enabled = $null }
    It 'a token, a SAS signature and a password in the step''s lines are redacted' {
        # built at run time: a token-shaped literal in shipped code trips the publish sanitizer
        $script:FakeJwt = ('ey' + 'JhbGciOiJSUzI1NiJ9') + '.' + ('ey' + 'JhdWQiOiJ4In0') + '.c2lnbmF0dXJlc2lnbmF0dXJl'
        $lines = @('[ERROR] upload failed: https://st.blob.core.windows.net/c/x?sv=2024&sig=SECRETSIG123&se=2026 returned 403',
                   ('Authorization: Bearer ' + $script:FakeJwt), 'password=Hunter2Secret;')
        $c = New-Capture
        $rc = [pscustomobject]@{ Engine = 'flow'; ShardIndex = 0; StartedAt = $script:Now.AddMinutes(-5); FailedStep = 'asset-tagging'
                                 FailedStepError = (Get-SIErrorLines -Lines $lines); FailedStepErrorClass = '' }
        $null = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'error' -ErrorMessage 'Daily pipeline · failed' -Context $script:Id -Transport $c.Transport -Now $script:Now
        $t = @($c.List | Where-Object { $_.Kind -eq 'run' })[0].ErrorText
        $t | Should -Not -Match ('SECRETSIG123|Hunter2Secret|' + [regex]::Escape($script:FakeJwt.Substring(0, 30)))
        $t | Should -Match 'sig=\[redacted\]'
    }
}

Describe 'the step''s run log is found (container storage / VM folder)' {
    It 'the latest transcript of THAT engine inside the step''s window, a producer log counts, another engine does not' {
        $names = @('run-logs/identity/identity_container_20261010T190000Z.log', 'run-logs/identity/identity_container_20261010T192100Z.log',
                   'run-logs/identity-producer/identity-producer_container_20261010T192200Z.log', 'run-logs/endpoint/endpoint_container_20261010T192300Z.log',
                   'run-logs/identity/identity_container_20261011T010000Z.log')
        Select-SIJobFlowStepLog -Names $names -Engine 'identity' -Key 'identity' -StartedUtc ([datetime]'2026-10-10T19:20:00Z') -EndedUtc ([datetime]'2026-10-10T19:25:00Z') | Should -Be 'run-logs/identity-producer/identity-producer_container_20261010T192200Z.log'
        Select-SIJobFlowStepLog -Names $names -Engine 'privilege-tier-classifier' -Key 'ptc' -StartedUtc ([datetime]'2026-10-10T19:20:00Z') -EndedUtc ([datetime]'2026-10-10T19:25:00Z') | Should -Be ''
    }
    It 'the reader returns the lines through its seams, and never throws' {
        $rd = New-SIJobFlowStepLogReader -ListNames { param($e) @("run-logs/$e/${e}_container_20261010T192100Z.log") } -ReadText { param($n) "line one`n[ERROR] it broke" }
        $r = $rd.Read('caj-si-identity', [datetime]'2026-10-10T19:20:00Z', [datetime]'2026-10-10T19:25:00Z')
        $r.Name | Should -Be 'run-logs/identity/identity_container_20261010T192100Z.log'
        @($r.Lines)[-1] | Should -Be '[ERROR] it broke'
        $bad = New-SIJobFlowStepLogReader -ListNames { throw 'storage down' }
        $bad.Read('identity', [datetime]'2026-10-10T19:20:00Z', [datetime]'2026-10-10T19:25:00Z') | Should -BeNullOrEmpty
    }
    It 'the pipeline runner wires it: the failed step''s class + lines go on the run context it reports' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\flow\Invoke-SIJobFlowRun.ps1'))
        $src | Should -Match ([regex]::Escape('$pipeFail = Get-SIJobFlowStepFailure -Step $pipeBad[0]'))
        $src | Should -Match ([regex]::Escape('-NotePropertyName FailedStepError -NotePropertyValue'))
        $src | Should -Match ([regex]::Escape('-NotePropertyName FailedStepErrorClass -NotePropertyValue'))
        $src | Should -Match ([regex]::Escape('New-SIJobFlowStepLogReader -StorageAccount'))
    }
}
