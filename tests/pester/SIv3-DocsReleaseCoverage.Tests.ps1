#Requires -Version 5.1
<#
    The customer docs (ProductDocs, published on invardia.com and shipped in the web app) describe what the code does
    (framework DOCS-1.6 point 2 / DOCS-1.7 point 2). Each statement here is checked in the page AND tied to the code it
    describes, so neither side drifts silently:
      * the Access page lists the support sessions Invardia Support opened: the newest 50, granted only;
      * a run Azure moves to another machine is not queued a second time (the request names its job execution);
      * switching the reports off sends one last report, then nothing (operations page agrees with the settings page);
      * the status report names the configuration backup, the settings changed and the waiting requests.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Docs = [IO.Path]::Combine($script:SIRoot, 'pro-management', 'src', 'SI.Management.Web', 'ProductDocs')
    function script:Read-SIDocPage([string]$Name) { [IO.File]::ReadAllText([IO.Path]::Combine($script:Docs, $Name)) -replace '\s+', ' ' }
    function script:Read-SICode([string]$Rel) { [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, $Rel)) }
}

Describe 'the customer docs describe the shipped behaviour' -Tag 'none' {
    It 'support-access names the Access page list of support sessions, the newest 50, as the code reads them' {
        $p = Read-SIDocPage 'support-access.md'
        $p | Should -Match 'The \*Access\* page in the web app \(SuperAdmin\) lists the support sessions Invardia Support opened'
        $p | Should -Match 'the newest 50: when, who at Invardia asked, the level, until when the access lasts, the ticket, the reason and the Invardia Support app'
        $code = Read-SICode 'pro-management/src/SI.Management.Web/Auth/AccessStore.cs'
        $code | Should -Match 'SELECT TOP \(50\)'
        $code | Should -Match "g\.Outcome = N'granted'"
        (Read-SICode 'pro-management/src/SI.Management.Web/Program.cs') | Should -Match 'AuthorizePage\("/Admin/Access", Policies\.SuperAdmin\)'
    }

    It 'pipeline names the moved run, and the queue still refuses a second row of the same job execution' {
        (Read-SIDocPage 'pipeline.md') | Should -Match 'If Azure moves a run to another machine, the run you asked for is still run once: it is not queued a second time\.'
        (Read-SICode 'engine/_shared/SI-Pipeline.ps1') | Should -Match "Outcome = 'SameExecution'"
        (Read-SICode 'engine/flow/Invoke-SIJobFlowRun.ps1') | Should -Match 'CONTAINER_APP_JOB_EXECUTION_NAME'
    }

    It 'operations names the one last report when reports are switched off, as the heartbeat does' {
        (Read-SIDocPage 'operations.md') | Should -Match 'turns every report off: one last report tells Invardia that reports are off, and nothing is sent after that'
        (Read-SICode 'engine/_shared/SI-HeartbeatJob.ps1') | Should -Match 'last-off'
    }

    It 'the status report row names the configuration backup, the settings changed and the waiting requests' {
        $p = Read-SIDocPage 'operations.md'
        $p | Should -Match 'when the configuration backup last made a good copy, its last try and whether it worked'
        $p | Should -Match 'how many settings changed in the last 24 hours, never which ones or their values'
        $p | Should -Match 'the oldest requests waiting in the run queue, at most five'
        $f = Read-SICode 'engine/_shared/SI-HeartbeatFields.ps1'
        $f | Should -Match 'MaxQueuedRequests\s+=\s+5'
        $f | Should -Match "QueuedRequestRequesters = @\('person', 'support', 'update', 'schedule', 'unknown'\)"
        $f | Should -Match 'function ConvertTo-SIHeartbeatBackup\b'
        $f | Should -Match 'function ConvertTo-SIHeartbeatSettingsChanged\b'
    }

    It 'the status report row names the open problems: code, title, how serious, since when, at most 20, and whether the list is complete' {
        $p = Read-SIDocPage 'operations.md'
        $p | Should -Match 'the open problems at the install, at most 20: each one''s published code, its title, how serious it is and since when it holds'
        $p | Should -Match 'whether that list is complete'
        $f = Read-SICode 'engine/_shared/SI-HeartbeatFields.ps1'
        $f | Should -Match 'function ConvertTo-SIHeartbeatAlerts\b'
        $f | Should -Match 'AlertsMax\s+=\s+20'
        $f | Should -Match "AlertItem\s+=\s+@\('type', 'object', 'severity', 'firstUtc', 'lastUtc', 'count', 'mailed'\)"
        $f | Should -Match "AlertSeverityByPriority = @\{ P1 = 'critical'; P2 = 'warning'; P3 = 'warning'; P4 = 'info' \}"
    }

    It 'a Setup report row carries the install''s links, https only, left out when the links switch is off' {
        $p = Read-SIDocPage 'operations.md'
        $p | Should -Match '\| Setup \| An install with an install key: once a day, with the status report \|'
        $p | Should -Match 'the install''s links \(the web app and the MCP server, https only\), the same links the status report sends'
        $p | Should -Match 'With \*Send this install''s links to Invardia\* off, the links are left out of both reports'
        $s = Read-SICode 'engine/_shared/SI-SetupUplink.ps1'
        $s | Should -Match 'function Get-SISetupReportEndpoints\b'
        $s | Should -Match 'Test-SITelemetrySendEndpoints'
        (Read-SICode 'engine/_shared/SI-TelemetrySend.ps1') | Should -Match "Kind -eq 'heartbeat' -and \`$Endpoints -and .*Test-SITelemetrySendEndpoints"
        (Read-SICode 'engine/_shared/SI-TelemetryEndpoints.ps1') | Should -Match "Labels\s+=\s+@\{ web = 'SecurityInsight web app'; mcp = 'SecurityInsight MCP server' \}"
        (Read-SICode 'config/settings.catalog.locked.json') | Should -Match '"label": "Send this install''s links to Invardia"'
    }
}
