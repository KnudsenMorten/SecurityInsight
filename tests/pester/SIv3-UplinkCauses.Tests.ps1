#Requires -Version 5.1
<#
    #709 / framework 8.16 UPLINK-CAUSES -- engine/_shared/SI-UplinkCauses.ps1 and its use by SI-TelemetrySend.ps1.
    OFFLINE: no network, no database (every reader is a stub). The run record's Reports[] (the shape, Code + CauseClass
    always, at most 20 most severe first, Detail scrubbed and at most 500, never anonymous), the error codes against the
    catalogue (data-model/errors.locked.json), a broken mapping or a refused record that still sends the run record, the
    heartbeat's Capabilities / CiColumns / Licences, and the failure mail's reference codes.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:SavedEndpointEnv = $env:SI_TELEMETRY_ENDPOINT
    $env:SI_TELEMETRY_ENDPOINT = 'https://127.0.0.1:9/api/uplink/v1/report'
    . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')
    $script:Catalogue = @(Get-Content -LiteralPath (Join-Path $script:SIRoot 'data-model\errors.locked.json') -Raw | ConvertFrom-Json)
    $script:Posts = New-Object System.Collections.Generic.List[object]
    $script:StubOk = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $script:Posts.Add(($Record | ConvertTo-Json -Depth 8 -Compress | ConvertFrom-Json)); [pscustomobject]@{ Status = 'ok'; Reason = 'accepted' } }
    # Invardia 1.0.477 refuses (422) a record that carries Reports -- the sender must send it again without them
    $script:Stub422 = { param($Record, $Endpoint, $AccessCode, $TimeoutSec)
        $j = $Record | ConvertTo-Json -Depth 8 -Compress
        if ($Record.PSObject.Properties['Reports']) { return [pscustomobject]@{ Status = 'failed'; Reason = 'uplink POST failed: 422 (Unprocessable Entity)' } }
        $script:Posts.Add(($j | ConvertFrom-Json)); [pscustomobject]@{ Status = 'ok'; Reason = 'accepted' } }
    function script:New-Ctx([string]$Mode = 'identified', [string]$Dir) {
        [pscustomobject]@{ Mode = $Mode; Endpoint = 'https://stub.example.test/report'
                           AccessCode = $(if ($Mode -eq 'anonymous') { 'invardia-community-telemetry-v1' } else { 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz' })
                           Edition = $(if ($Mode -eq 'anonymous') { 'community' } else { 'pro' }); LicenceState = $(if ($Mode -eq 'anonymous') { 'none' } else { 'valid' })
                           Version = '3.0.0.202610151900'; Hosting = 'container'; RuntimeIdentity = 'mi-container'
                           InstallId = $(if ($Mode -eq 'anonymous') { '0f3c9a2e-5b7d-4c1a-9e8f-1a2b3c4d5e6f' } else { '' })
                           TenantId = $(if ($Mode -eq 'anonymous') { '' } else { '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6' }); StateDirectory = $Dir; Endpoints = @() }
    }
    function script:New-Fact([string]$Report, [string]$State, [string]$Why) {
        [pscustomobject]@{ Report = $Report; State = $State; Why = $Why; StartedUtc = [datetime]'2026-10-15T06:00:00Z'; RunMs = 1234; Rows = 3; SourceCount = 4; Buckets = 2
                           QueryHash = ('ab' * 32); Retries = @{ '429' = 1; '504' = 2 }; LastGoodRows = 4; LastGoodRunMs = $null; LastGoodQueryHash = ('cd' * 32) }
    }
    function script:Send-Run($Causes, [string]$Mode = 'identified', [scriptblock]$Transport = $script:StubOk) {
        $script:Posts.Clear(); $global:SI_TelemetryHalted = $null; $global:SI_TelemetryWarned = $null; $global:SI_Telemetry_Enabled = $null; $global:ReportTemplate = 'RiskAnalysis_Detailed'
        $rc = [pscustomobject]@{ RunId = 'run-1'; Engine = 'risk-analysis'; ShardIndex = 0; StartedAt = [datetime]'2026-10-15T06:00:00Z'; ReportCauses = $Causes }
        $res = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'success-partial' -ErrorMessage 'reports not complete' -AssetCount 10 `
            -Context (New-Ctx -Mode $Mode -Dir $TestDrive) -Transport $Transport -Now ([datetime]'2026-10-15T07:00:00Z') -NoHeartbeat
        [pscustomobject]@{ Result = $res; Run = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'run' })[0] }
    }
}

AfterAll {
    $env:SI_TELEMETRY_ENDPOINT = $script:SavedEndpointEnv
    $global:SI_TelemetryHalted = $null; $global:SI_TelemetryContext = $null; $global:SI_Telemetry_Enabled = $null; $global:SI_CapabilityProbe = $null
    $global:SI_UplinkRetryAnswers = $null; $global:SI_UplinkCurrentReport = $null; $global:SI_UplinkCausesWarned = $null
}

Describe 'the catalogue (data-model/errors.locked.json)' -Tag 'none' {
    It 'every entry has the same shape, a stable code and a CauseClass of the closed list' {
        $keys = @('code', 'title', 'causeClass', 'appliesTo', 'customerText', 'internalNote', 'whoActs', 'priority', 'opensTicket', 'action', 'fixedIn', 'waitForFix', 'steps', 'lesson', 'since')
        $c = Get-SIUplinkCausesContract
        foreach ($e in $script:Catalogue) {
            # 3.1.83 (Invardia ruling R1): a generic run code carries one more field, last, "generic": true -- nothing else may differ
            if ($e.PSObject.Properties['generic']) { @($e.PSObject.Properties.Name) | Should -Be (@($keys) + 'generic') -Because $e.code; $e.generic | Should -BeTrue -Because $e.code }
            else { @($e.PSObject.Properties.Name) | Should -Be $keys -Because $e.code }
            $e.code | Should -MatchExactly $c.CodePattern
            $c.CauseClasses | Should -Contain $e.causeClass
            $c.Actions | Should -Contain $e.action
        }
        @($script:Catalogue | ForEach-Object code | Select-Object -Unique).Count | Should -Be $script:Catalogue.Count -Because 'a code is never reused'
    }
    It 'has the known codes and a GENERIC code for every CauseClass, of that class' {
        $codes = @($script:Catalogue | ForEach-Object code)
        foreach ($k in 'si-ra-0101', 'si-ra-0102', 'si-ra-0103', 'si-ra-0201', 'si-ra-0302', 'si-set-0401', 'si-ra-0900') { $codes | Should -Contain $k }
        $c = Get-SIUplinkCausesContract
        foreach ($cls in $c.CauseClasses) {
            $g = $c.GenericCodes[$cls]
            $g | Should -Not -BeNullOrEmpty -Because $cls
            ($script:Catalogue | Where-Object code -eq $g).causeClass | Should -Be $cls
        }
    }
    It 'every code the mapper can return is in the catalogue' {
        $c = Get-SIUplinkCausesContract
        $all = @('si-ra-0101', 'si-ra-0102', 'si-ra-0103', 'si-ra-0201', 'si-ra-0302', 'si-set-0401', $c.UnknownCode) + @($c.GenericCodes.Values)
        foreach ($k in $all) { @($script:Catalogue | ForEach-Object code) | Should -Contain $k }
    }
}

Describe 'the cause and the code of one report' {
    It 'maps <Why> to <Code> (<Cls>)' -ForEach @(
        @{ State = 'NotApplicable'; Why = "Failed to resolve table or column expression named 'DeviceTvmSoftwareVulnerabilities'"; Code = 'si-ra-0101'; Cls = 'missing-licence'; Name = 'devicetvmsoftwarevulnerabilities' }
        @{ State = 'Failed'; Why = "its query failed: Failed to resolve scalar expression named 'si_cmdb_id'"; Code = 'si-ra-0102'; Cls = 'missing-column'; Name = 'si-cmdb-id' }
        @{ State = 'Failed'; Why = 'its query failed: BadRequest SYN0002 Query could not be parsed at ''of'''; Code = 'si-ra-0103'; Cls = 'query-defect'; Name = 'syn0002' }
        @{ State = 'Deviated'; Why = "the run retrieved 4 row(s), more than the source's count of 3 -- nothing is missing"; Code = 'si-ra-0201'; Cls = 'count-more'; Name = '' }
        @{ State = 'Failed'; Why = 'it failed: 413 Request Entity Too Large'; Code = 'si-ra-0302'; Cls = 'too-large'; Name = 'query-body' }
        @{ State = 'Failed'; Why = 'it failed: SQL error 40 on the settings database sql-si-x'; Code = 'si-set-0401'; Cls = 'settings-unreachable'; Name = '' }
        @{ State = 'NotComplete'; Why = 'not complete: the source holds 449 row(s) for this report, the run retrieved 0'; Code = 'si-ra-0907'; Cls = 'count-less'; Name = '' }
        # 3.1.122: as many rows, but not equal to the whole answer: the same class, its own code -- fewer rows stay si-ra-0907, whatever else the text says
        @{ State = 'NotComplete'; Why = 'not complete: the query of report ''R'' was read in 2 parts (its result rows were cut) and could not be shown to be whole: the source holds 8 row(s) for this report, the run retrieved 8, but they are not the same rows. The findings are unknown for this run, not resolved.'; Code = 'si-ra-0921'; Cls = 'count-less'; Name = 'same-count' }
        @{ State = 'NotComplete'; Why = 'not complete: the source holds 8 row(s) for this report, the run retrieved 8, but 8 of the source''s have a tier and 7 of the run''s'; Code = 'si-ra-0921'; Cls = 'count-less'; Name = 'same-count' }
        @{ State = 'NotComplete'; Why = 'not complete: the source holds 2 row(s) for this report, the run retrieved 2, but the source''s count 21 issue(s) and the run''s 20'; Code = 'si-ra-0921'; Cls = 'count-less'; Name = 'same-count' }
        @{ State = 'NotComplete'; Why = 'not complete: the query of report ''R'' was read in 2 parts (its result rows were cut) and could not be shown to be whole: the source holds 8 row(s) for this report, the run retrieved 7. The findings are unknown for this run, not resolved.'; Code = 'si-ra-0907'; Cls = 'count-less'; Name = '' }
        @{ State = 'Failed'; Why = 'it failed: Response status code does not indicate success: 403 (Forbidden). graph.microsoft.com Authorization_RequestDenied'; Code = 'si-ra-0909'; Cls = 'permission'; Name = '' }
        @{ State = 'Failed'; Why = 'it failed: The request was canceled due to the configured HttpClient.Timeout of 900 seconds elapsing. TaskCanceledException'; Code = 'si-ra-0904'; Cls = 'platform-timeout'; Name = '' }
        @{ State = 'NotApplicable'; Why = 'SI-RA: advanced hunting is not provisioned in this tenant'; Code = 'si-ra-0901'; Cls = 'no-data-source'; Name = 'defender-xdr' }
        @{ State = 'Failed'; Why = 'it is not in this run'; Code = 'si-ra-0900'; Cls = 'unclassified'; Name = '' }
        # a SQL statement's temporary answer that arrived without its tag is the platform's; a text the test does not know stays unknown
        @{ State = 'Failed'; Why = 'it failed: Exception calling "ExecuteScalar" with "3" argument(s): "The log for database ''x'' is not available."'; Code = 'si-ra-0904'; Cls = 'platform-timeout'; Name = '' }
        @{ State = 'Failed'; Why = 'it failed: Exception calling "ExecuteScalar" with "3" argument(s): "The database did something this test has never seen."'; Code = 'si-ra-0900'; Cls = 'unclassified'; Name = '' }
        # a read no number of parts makes fit has its own code; the service's words it quotes do not decide
        @{ State = 'Failed'; Why = "its query could not be sent: the lookup '_ciPeer' is more than Log Analytics can answer: read in 8 part(s), a part still stopped at the service's limit before it returned a row, so reading it in more parts cannot make it fit -- Log Analytics returned a PARTIAL answer (x: out of memory) -- Query execution has exceeded the allowed limits"; Code = 'si-ra-0302'; Cls = 'too-large'; Name = 'log-analytics-answer' }
        # a read that ended while the service was short of memory is the platform's, never too large
        @{ State = 'Failed'; Why = "it was not run: a lookup this report needs could not be read (the lookup '_ciPeer') -- Log Analytics is temporarily unavailable for it: it was short of memory each time it was asked, also after waiting. The findings are unknown for this run, not resolved."; Code = 'si-ra-0904'; Cls = 'platform-timeout'; Name = '' }
        # 3.0.30: a full database is its own known cause (the catalogue's si-data-1404), never the unknown si-ra-0900
        @{ State = 'Failed'; Why = "it failed: SQL error 40544 (line 1): The database 'sqldb-si' has reached its size quota. Partition or delete data, drop indexes, or consult the documentation for possible resolutions."; Code = 'si-data-1404'; Cls = 'too-large'; Name = 'database' }
        @{ State = 'Failed'; Why = 'it failed: Could not allocate space for object in database because the PRIMARY filegroup is full (1105)'; Code = 'si-data-1404'; Cls = 'too-large'; Name = 'database' }
        # 3.0.30: a temporary Azure SQL answer that outlasted the statement's retry is the platform's (si-ra-0904)
        @{ State = 'Failed'; Why = 'it failed: the database d answered a temporary Azure SQL error (A severe error occurred on the current command.); it was tried 7 time(s) -- transient-sql'; Code = 'si-ra-0904'; Cls = 'platform-timeout'; Name = '' }
    ) {
        $cause = Get-SIReportCause -State $State -Text $Why
        $cause.CauseClass | Should -Be $Cls
        $cause.MissingName | Should -Be $Name
        Resolve-SIReportCauseCode -Cause $cause | Should -Be $Code
    }
    It '3.1.122 read in parts and the source gave no count (<How>): <Code>, and the sentence says that -- never that rows are missing' -ForEach @(
        @{ How = 'too large to count'; Code = 'si-ra-0302'; Says = 'the source did not count it, so its rows could not be checked -- no row is known to be missing (report ''R'': its query could not be counted: it is more than Log Analytics can answer in one question -- Query execution has exceeded the allowed limits)' }
        @{ How = 'short of memory'; Code = 'si-ra-0904'; Says = 'the source did not count it, so its rows could not be checked -- no row is known to be missing (the report''s query could not be read -- Log Analytics is temporarily unavailable for it: it was short of memory each time it was asked, also after waiting. The findings are unknown for this run, not resolved.)' }
        @{ How = 'no number'; Code = 'si-ra-0904'; Says = 'the source''s count came back without a number, so its rows could not be checked -- no row is known to be missing' }
    ) {
        $why = 'not complete: the query of report ''R'' was read in 4 parts (its result rows were cut) and could not be shown to be whole: {0}. The findings are unknown for this run, not resolved.' -f $Says
        Resolve-SIReportCauseCode -Cause (Get-SIReportCause -State 'NotComplete' -Text $why) | Should -Be $Code
        $s = Get-SIReportCauseSentence -Fact ([pscustomobject]@{ Report = 'R_Detailed'; State = 'NotComplete'; Why = $why })
        $s | Should -Match 'checking its rows against the source'
        $s | Should -Match 'the source could not count the report, so it could not be checked -- no row is known to be missing'
        $s | Should -Not -Match 'fewer|retrieved'
    }
    It 'a full database: the catalogue''s si-data-1404 is too-large, opens a ticket and gives the customer a step' {
        $e = @($script:Catalogue | Where-Object code -eq 'si-data-1404')[0]
        $e | Should -Not -BeNullOrEmpty
        $e.causeClass | Should -Be 'too-large'
        $e.opensTicket | Should -BeTrue
        @($e.steps | Where-Object who -eq 'customer').Count | Should -Be 1
        @($e.steps | Where-Object who -eq 'customer')[0].text | Should -Match 'maximum size'
        (Get-SIUplinkCausesState).CauseClasses | Should -Not -Contain 'database-full' -Because 'the cause class list is Invardia''s closed list; a full database uses too-large + its own code'
    }
    It '#1462: a lookup the report needs that could not be read has its own code si-ra-0918, never the unknown si-ra-0900' {
        # the exact text every install sent on 3.1.54 (the Defender recommendation snapshot check)
        $why = "it was not run: a lookup this report needs could not be read -- whether the Defender for Cloud recommendation snapshot is complete could not be read: The term 'Invoke-LogAnalyticsKqlQuery' is not recognized as a name of a cmdlet, function, script file, or executable program."
        $cause = Get-SIReportCause -State 'NotComplete' -Text $why
        $cause.CauseClass | Should -Be 'query-defect'
        $cause.MissingName | Should -Be 'lookup'
        $cause.Known | Should -BeTrue
        Resolve-SIReportCauseCode -Cause $cause | Should -Be 'si-ra-0918'
        # the run record's item for that report
        $fact = [pscustomobject]@{ Report = 'Azure_Recommendations_Detailed'; State = 'NotComplete'; Why = $why }
        $items = @(ConvertTo-SIUplinkReports -Facts @($fact) -Version '3.1.57')
        $items.Count | Should -Be 1
        $items[0].Code | Should -Be 'si-ra-0918'
        $items[0].CauseClass | Should -Be 'query-defect'
        # a reason inside it that a rule already knows keeps its own cause (the rule is the last one)
        $t = Get-SIReportCause -State 'Failed' -Text 'it was not run: a lookup this report needs could not be read -- The request was canceled due to the configured HttpClient.Timeout of 900 seconds elapsing. TaskCanceledException'
        Resolve-SIReportCauseCode -Cause $t | Should -Be 'si-ra-0904'
        # a text without a lookup stays the unknown catch-all
        Resolve-SIReportCauseCode -Cause (Get-SIReportCause -State 'Failed' -Text 'it is not in this run') | Should -Be 'si-ra-0900'
    }
    It 'as many rows but not the same ones (si-ra-0921): its own title, customer text and support step, none of them saying that rows are missing' {
        $e = @($script:Catalogue | Where-Object code -eq 'si-ra-0921')[0]
        $few = @($script:Catalogue | Where-Object code -eq 'si-ra-0907')[0]
        $e | Should -Not -BeNullOrEmpty
        ($e.causeClass, $e.opensTicket, $e.action, $e.priority) | Should -Be @('count-less', $true, 'support', 'P2')
        $e.title | Should -Not -Be $few.title; $e.customerText | Should -Not -Be $few.customerText; $e.steps[0].text | Should -Not -Be $few.steps[0].text
        $e.customerText | Should -Match 'has as many rows as the source, but not the same ones'
        $e.customerText | Should -Match 'keeps its last complete result'
        $e.customerText | Should -Match 'read again at the next run'
        "$($e.title) $($e.customerText)" | Should -Not -Match '(?i)fewer|missing'
        "$($e.title) $($e.customerText) $($e.internalNote) $($e.steps[0].text)" | Should -Not -Match '(?i)\bparts?\b|\bcut at|\bslices?\b|\bhash|\bkey sum|PartedRead|too large' -Because 'how it was read is nothing for the reader (as si-ra-0919 and 0920)'
        ([IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'release', 'error-catalogue-changes.json')) | ConvertFrom-Json).'3.1.122'.'si-ra-0921' | Should -Not -BeNullOrEmpty
    }
    It 'the sentence of the cause: equal numbers never stand alone (<Says>)' -ForEach @(
        @{ But = 'they are not the same rows'; Says = 'not the same rows' }, @{ But = '8 of the source''s have a tier and 7 of the run''s'; Says = 'not with the same tiers' }
        @{ But = 'the source''s count 21 issue(s) and the run''s 20'; Says = 'not with the same number of issues' }) {
        $t = 'not complete: the source holds 8 row(s) for this report, the run retrieved 8, but ' + $But
        Get-SIReportCauseWhy -State 'NotComplete' -Text $t -Cause (Get-SIReportCause -State 'NotComplete' -Text $t) | Should -Match ('as many as the source holds, but ' + $Says)
    }
    It '#1462: si-ra-0918 is in the catalogue (support, opens a ticket) and both catalogue copies are the same' {
        $e = @($script:Catalogue | Where-Object code -eq 'si-ra-0918')[0]
        $e | Should -Not -BeNullOrEmpty
        $e.causeClass | Should -Be 'query-defect'
        $e.action | Should -Be 'support'
        $e.opensTicket | Should -BeTrue
        $sol = $script:SIRoot
        $a = [IO.File]::ReadAllText((Join-Path $sol 'data-model/errors.locked.json'))
        $b = [IO.File]::ReadAllText((Join-Path $sol 'pro-management/src/SI.Management.Core/ProData/DataModel/errors.locked.json'))
        $b | Should -BeExactly $a
    }
    It '#1462 (b2): the catch-all si-ra-0900 goes as class unclassified (Invardia splits it by report + text); a recognised cause keeps its class' {
        $c = Get-SIUplinkCausesContract
        $c.CauseClasses | Should -Contain 'unclassified'
        $c.GenericCodes['unclassified'] | Should -Be 'si-ra-0900'
        @($script:Catalogue | Where-Object code -eq 'si-ra-0900')[0].causeClass | Should -Be 'unclassified'
        $facts = @(
            [pscustomobject]@{ Report = 'R_Unknown'; State = 'Failed'; Why = 'it failed: something this test has never seen' }
            [pscustomobject]@{ Report = 'R_Syntax'; State = 'Failed'; Why = 'its query failed: BadRequest SYN0002 Query could not be parsed at ''of''' }
            [pscustomobject]@{ Report = 'R_Timeout'; State = 'Failed'; Why = 'it failed: The request was canceled due to the configured HttpClient.Timeout of 900 seconds elapsing. TaskCanceledException' }
        )
        $items = @(ConvertTo-SIUplinkReports -Facts $facts -Version '3.1.57')
        $by = @{}; foreach ($i in $items) { $by[$i.Report] = $i }
        $by['r-unknown'].Code | Should -Be 'si-ra-0900'
        $by['r-unknown'].CauseClass | Should -Be 'unclassified'
        $by['r-syntax'].Code | Should -Be 'si-ra-0103'
        $by['r-syntax'].CauseClass | Should -Be 'query-defect'
        $by['r-timeout'].Code | Should -Be 'si-ra-0904'
        $by['r-timeout'].CauseClass | Should -Be 'platform-timeout'
        # the wire shape Invardia takes for a class (reportcauses.ts CAUSE_CLASS_PATTERN)
        'unclassified' | Should -MatchExactly '^[a-z0-9-]{1,40}$'
    }
    It 'Action / FixedIn: a fix this version already has is support, never a broken promise' {
        $e = $script:Catalogue | Where-Object code -eq 'si-ra-0102'
        (Get-SIUplinkCatalogueAction -Entry $e -Version '3.0.0.202610151000').Action | Should -Be 'fixed-in'
        (Get-SIUplinkCatalogueAction -Entry $e -Version '3.0.0.202610151000').FixedIn | Should -Be $e.fixedIn
        $now = Get-SIUplinkCatalogueAction -Entry $e -Version '3.0.0.202610152300+abc1234'
        $now.Action | Should -Be 'support'; $now.FixedIn | Should -BeNullOrEmpty
        (Get-SIUplinkCatalogueAction -Entry $null -Version '3.0.0').Action | Should -Be 'support'
    }
    It '#763: a count-more on a COMPLETE report is NOT a report item (no fix request); it is a note' {
        $fact = [pscustomobject]@{ Report = 'Attack_Paths_Summary_Credential_Based_Lateral_Movement'; State = 'Complete'; Rows = 3; SourceCount = 2; Why = "the run retrieved 3 row(s), more than the source's count of 2 -- nothing is missing" }
        @(ConvertTo-SIUplinkReports -Facts @($fact) -Version '3.0.0-rc.1267+08c23b1').Count | Should -Be 0
        @(Get-SIUplinkMailCodes -Facts @($fact)).Count | Should -Be 0
        $n = @(Get-SIUplinkReportNotes -Facts @($fact))
        $n.Count | Should -Be 1
        $n[0].Report | Should -Be 'Attack_Paths_Summary_Credential_Based_Lateral_Movement'
        $n[0].Rows | Should -Be 3; $n[0].SourceCount | Should -Be 2
        $n[0].Note | Should -Match 'no action'
        # a count-more on a report that is NOT complete stays as it was: a report item
        $dev = [pscustomobject]@{ Report = 'R2'; State = 'Deviated'; Why = "the run retrieved 4 row(s), more than the source's count of 3 -- nothing is missing" }
        @(ConvertTo-SIUplinkReports -Facts @($dev) -Version '3.0.0').Count | Should -Be 1
        @(Get-SIUplinkReportNotes -Facts @($dev)).Count | Should -Be 0
    }
    It 'the run record''s causes are compared with the RELEASE version (BUILD.json release), not the rc display' {
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')) | Should -Match ([regex]::Escape('-Version (Get-SITelemetryReleaseVersion)'))
    }
}

Describe 'Reports[] -- the shape and the rules' {
    It 'every item has exactly the contract''s fields, ids only, Code + CauseClass always' {
        $items = @(ConvertTo-SIUplinkReports -Facts @(New-Fact 'Identity_SPN_OwnerMismatch' 'Failed' 'its query failed: SYN0002') -Identified -Version '3.0.0.202610151900' -Region 'West Europe')
        $items.Count | Should -Be 1
        $i = $items[0]
        @($i.PSObject.Properties.Name) | Should -Be @('Report', 'Code', 'CauseClass', 'MissingName', 'MissingLicence', 'Bucket', 'FixedIn', 'Action', 'RunMs', 'Rows', 'LastGoodRunMs', 'LastGoodRows',
                                                      'SourceCount', 'Buckets', 'Retries', 'QueryHash', 'QueryChanged', 'Region', 'StartedUtc', 'Detail')
        $i.Report | Should -MatchExactly '^[a-z0-9-]{1,60}$'
        $i.Report | Should -Be 'identity-spn-ownermismatch'
        $i.Code | Should -Be 'si-ra-0103'
        $i.CauseClass | Should -Be 'query-defect'
        $i.Region | Should -Be 'west-europe'
        $i.StartedUtc | Should -Be '2026-10-15T06:00:00Z'
        [long]$i.RunMs | Should -Be 1234; [long]$i.Rows | Should -Be 3; [long]$i.SourceCount | Should -Be 4; [long]$i.Buckets | Should -Be 2; [long]$i.LastGoodRows | Should -Be 4
        $i.Retries.'429' | Should -Be 1; $i.Retries.'502' | Should -Be 0; $i.Retries.'504' | Should -Be 2
        $i.QueryHash.Length | Should -BeLessOrEqual 16
        $i.QueryChanged | Should -BeTrue
        $i.LastGoodRunMs | Should -BeNullOrEmpty -Because 'not known is null, never guessed'
    }
    It 'never more than 20 items, failures first and the most severe first' {
        $f = @(1..20 | ForEach-Object { New-Fact ("NA_$_") 'NotApplicable' "Failed to resolve table or column expression named 'DeviceTvmSoftwareVulnerabilities'" }) +
             @(1..10 | ForEach-Object { New-Fact ("More_$_") 'Deviated' "the run retrieved 4 row(s), more than the source's count of 3" }) +
             @(New-Fact 'Lost' 'NotComplete' 'not complete: the source holds 9 row(s) for this report, the run retrieved 1') +
             @(New-Fact 'Settings' 'Failed' 'it failed: SQL error 40')
        $items = @(ConvertTo-SIUplinkReports -Facts $f -Identified -Version '3.0.0')
        $items.Count | Should -Be 20
        $items[0].CauseClass | Should -Be 'settings-unreachable'
        $items[1].CauseClass | Should -Be 'count-less'
        @($items | Where-Object CauseClass -eq 'count-more').Count | Should -Be 0 -Because 'the least severe are the ones left out'
    }
    It 'a secret in the engine''s error is scrubbed from Detail, which stays within 500 characters' {
        # the token is put together at run time, so the shipped test file itself carries no token shape (the publish scan)
        $jwt = ('e' + 'yJhbGciOiJIUzI1NiJ9') + '.' + ('e' + 'yJzdWIiOiIxMjM0NTY3ODkwIn0') + '.abcdefghijklmnop'
        # every secret-shaped part is joined at run time too, so the file carries none (REPO-PROTECTION: no inline allow)
        $pw = 'Sup3r' + 'S3cret!'; $cs = 'client_' + 'secret=' + 'abc123'; $key = 'key=' + 'Q2xpZW50U2VjcmV0' + 'VmFsdWUxMjM0NTY3ODkwYWJjZGVm'
        $why = "it failed: Login failed; Server=tcp:sql-si.example.net;Pass" + "word=$pw; Bearer $jwt $cs $key sig=AbC%2Bdef " + ('x' * 900)
        $i = @(ConvertTo-SIUplinkReports -Facts @(New-Fact 'R1' 'Failed' $why) -Identified -Version '3.0.0')[0]
        $i.Detail | Should -Not -BeNullOrEmpty
        $i.Detail.Length | Should -BeLessOrEqual 500
        $i.Detail | Should -Not -Match 'Sup3rS3cret|eyJhbGci|abc123|Q2xpZW50U2VjcmV0|AbC%2Bdef'
        Test-SIUplinkLooksSecret $i.Detail | Should -BeFalse
    }
    It 'Detail is the FIRST line only, and a Detail that still looks like a secret is dropped' {
        ConvertTo-SIUplinkDetail "first line`nsecond line" | Should -Be 'first line'
        Mock -CommandName ConvertTo-SITelemetryErrorText -MockWith { param($Text) ('-----BEGIN ' + 'PRIVATE ' + 'KEY-----') + ' still here' }
        ConvertTo-SIUplinkDetail 'anything' | Should -BeNullOrEmpty
    }
    It 'anonymous: no Detail at all' {
        $i = @(ConvertTo-SIUplinkReports -Facts @(New-Fact 'R1' 'Failed' 'it failed: SYN0002') -Version '3.0.0')[0]
        $i.PSObject.Properties['Detail'] | Should -BeNullOrEmpty
    }
    It 'a broken catalogue still gives every item a code (the generic ones)' {
        $i = @(ConvertTo-SIUplinkReports -Facts @(New-Fact 'R1' 'NotComplete' 'not complete: the source holds 9 row(s) for this report, the run retrieved 1') -Version '3.0.0' -Catalogue @())[0]
        $i.Code | Should -Be 'si-ra-0907'
        $i.Action | Should -Be 'support'
    }
    It 'a cause mapping that throws still gives the item Code + CauseClass (si-ra-0900)' {
        Mock -CommandName Get-SIReportCause -MockWith { throw 'mapping broke' }
        $i = @(ConvertTo-SIUplinkReports -Facts @(New-Fact 'R1' 'Failed' 'x') -Version '3.0.0')[0]
        $i.Code | Should -Be 'si-ra-0900'
        $i.CauseClass | Should -Be 'unclassified'
    }
    It 'facts that cannot be read give no Reports -- never a throw' {
        { ConvertTo-SIUplinkReports -Facts @($null, 42, 'text', @{ }) } | Should -Not -Throw
        @(ConvertTo-SIUplinkReports -Facts $null).Count | Should -Be 0
    }
    It 'the record stays within the uplink''s 16 KB: Details shortened, then items left out' {
        $f = @(1..20 | ForEach-Object { New-Fact ("Report_With_A_Long_Name_$_") 'Failed' ("it failed: " + ('word ' * 200)) })
        $items = @(ConvertTo-SIUplinkReports -Facts $f -Identified -Version '3.0.0')
        $rec = [pscustomobject]@{ Kind = 'run'; Reports = $items }
        $null = Limit-SIUplinkRecordSize -Record $rec
        [System.Text.Encoding]::UTF8.GetByteCount(($rec | ConvertTo-Json -Depth 8 -Compress)) | Should -BeLessOrEqual 15000
        @($rec.Reports).Count | Should -BeGreaterThan 0
    }
}

Describe 'SQL''s own error number: the log and the Detail only' {
    BeforeAll {
        $script:SqlFact = [pscustomobject]@{ Report = 'R_Detailed'; State = 'Failed'; Why = 'it failed: Exception calling "ExecuteScalar" with "3" argument(s): "Something the database said."'; SqlNumbers = '9001,3314' }
    }
    It 'an identified record''s Detail carries it, in front of the engine''s line' {
        $i = @(ConvertTo-SIUplinkReports -Facts @($script:SqlFact) -Identified -Version '3.0.0')[0]
        $i.Detail | Should -Match 'SQL 9001,3314: it failed'
    }
    It 'an anonymous record has no text at all' {
        $i = @(ConvertTo-SIUplinkReports -Facts @($script:SqlFact) -Version '3.0.0')[0]
        $i.PSObject.Properties['Detail'] | Should -BeNullOrEmpty
    }
    It 'anything but numbers is left out' {
        $f = [pscustomobject]@{ Report = 'R_Detailed'; State = 'Failed'; Why = 'it failed: x'; SqlNumbers = 'not a number' }
        $i = @(ConvertTo-SIUplinkReports -Facts @($f) -Identified -Version '3.0.0')[0]
        $i.Detail | Should -Not -Match 'SQL not'
    }
    It 'the report''s facts carry it beside the reason, and the reason stays without it' {
        $f = @(Get-SIReportCauseFacts -Notes @{ R = @{ SqlNumbers = '9001' } } -Failures @(@{ Report = 'R'; Why = 'it failed: x' }))[0]
        $f.SqlNumbers | Should -Be '9001'
        $f.Why | Should -Be 'it failed: x'
    }
    It 'the report loop notes it apart from the reason it records (source)' {
        $eng = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'))
        $eng | Should -Match 'Set-RAReportNote -ReportName \(\[string\]\$ReportName\) -Values @\{ SqlNumbers = \[string\]\$__sqlNumbers \}'
        $eng | Should -Match ([regex]::Escape('-Reason ("it failed{1}: {0}" -f $_.Exception.Message, (Get-RAFaultPlace -ErrorRecord $_))'))
    }
}

Describe 'the run record carries Reports -- and a Reports problem never costs the record' {
    It 'identified: the run record carries Reports with Detail' {
        $s = Send-Run @(New-Fact 'Device_Missing_CVEs_Detailed' 'NotApplicable' "Failed to resolve table or column expression named 'DeviceTvmSoftwareVulnerabilities'")
        $s.Result.Status | Should -Be 'ok'
        @($s.Run.Reports).Count | Should -Be 1
        $s.Run.Reports[0].Code | Should -Be 'si-ra-0101'
        $s.Run.Reports[0].Report | Should -Be 'device-missing-cves-detailed'
        $s.Run.Reports[0].Detail | Should -Not -BeNullOrEmpty
    }
    It 'anonymous: Reports without Detail' {
        $s = Send-Run @(New-Fact 'R1' 'Failed' 'it failed: SYN0002') 'anonymous'
        $s.Run.Reports[0].Code | Should -Be 'si-ra-0103'
        $s.Run.Reports[0].PSObject.Properties['Detail'] | Should -BeNullOrEmpty
    }
    It 'a mapping that throws still sends the run record' {
        Mock -CommandName ConvertTo-SIUplinkReports -MockWith { throw 'boom' }
        $s = Send-Run @(New-Fact 'R1' 'Failed' 'x')
        $s.Result.Status | Should -Be 'ok'
        $s.Run | Should -Not -BeNullOrEmpty
        $s.Run.PSObject.Properties['Reports'] | Should -BeNullOrEmpty
    }
    It 'a record Invardia refuses WITH Reports is sent again without them' {
        $s = Send-Run @(New-Fact 'R1' 'Failed' 'it failed: SYN0002') 'identified' $script:Stub422
        $s.Result.Status | Should -Be 'ok'
        $s.Run | Should -Not -BeNullOrEmpty
        $s.Run.PSObject.Properties['Reports'] | Should -BeNullOrEmpty
        $global:SI_TelemetryHalted | Should -BeNullOrEmpty
    }
    It 'a run without report causes carries no Reports field' {
        $s = Send-Run $null
        $s.Run.PSObject.Properties['Reports'] | Should -BeNullOrEmpty
    }
}

Describe 'the run''s report facts (Risk Analysis)' {
    It 'failed, not complete, not applicable and deviated reports are in; a clean report is not' {
        $notes = @{
            'Clean' = @{ StartedUtc = [datetime]'2026-10-15T06:00:00Z'; EndedUtc = [datetime]'2026-10-15T06:00:05Z'; State = 'Complete'; Why = ''; Rows = 5 }
            'NA'    = @{ StartedUtc = [datetime]'2026-10-15T06:00:00Z'; EndedUtc = [datetime]'2026-10-15T06:00:01Z'; State = 'NotApplicable'; Why = 'Account is not provisioned'; Rows = 0 }
            'More'  = @{ State = 'Complete'; Why = "the run retrieved 4 row(s), more than the source's count of 3 -- nothing is missing"; Rows = 4; SourceCount = 3 }
            'Fail'  = @{ StartedUtc = [datetime]'2026-10-15T06:00:00Z'; EndedUtc = [datetime]'2026-10-15T06:00:02Z' }
        }
        $f = @(Get-SIReportCauseFacts -Notes $notes -Failures @(@{ Report = 'Fail'; Why = 'its query failed: SYN0002' }, @{ Report = 'Missing'; Why = 'it is not in this run' }) `
                -Done @{ Fail = 'NotComplete' } -Retries @{ Fail = @{ '429' = 3 } } -LastGood @{ Fail = @{ Rows = '7'; QueryHash = 'abc' } })
        @($f | ForEach-Object Report | Sort-Object) | Should -Be @('Fail', 'Missing', 'More', 'NA')
        ($f | Where-Object Report -eq 'Fail').State | Should -Be 'Failed'
        ($f | Where-Object Report -eq 'Fail').RunMs | Should -Be 2000
        ($f | Where-Object Report -eq 'Fail').LastGoodRows | Should -Be '7'
        ($f | Where-Object Report -eq 'Fail').Retries.'429' | Should -Be 3
        ($f | Where-Object Report -eq 'NA').State | Should -Be 'NotApplicable'
        ($f | Where-Object Report -eq 'More').State | Should -Be 'Complete' -Because '#814: a complete report with more rows than the source counted keeps its verdict'
    }
    It '#814: a COMPLETE report (Summary or Detailed) with more rows than the source counted is a note on the way to Invardia, never a report item' {
        $why = "the run retrieved 3 row(s), more than the source's count of 2 -- nothing is missing"
        foreach ($r in 'Attack_Paths_Summary_Credential_Based_Lateral_Movement', 'Attack_Paths_Detailed_Credential_Based_Lateral_Movement') {
            # the verdict as the run keeps it: on the report's note, or only in the run's verdicts
            foreach ($case in @(@{ Notes = @{ $r = @{ State = 'Complete'; Why = $why; Rows = 3; SourceCount = 2 } }; Done = @{} },
                                @{ Notes = @{ $r = @{ Why = $why; Rows = 3; SourceCount = 2 } }; Done = @{ $r = 'Complete' } })) {
                $f = @(Get-SIReportCauseFacts -Notes $case.Notes -Done $case.Done)
                $f.Count | Should -Be 1
                @(ConvertTo-SIUplinkReports -Facts $f -Identified -Version '3.0.0.202610221600').Count | Should -Be 0 -Because "$r is complete: nothing is missing"
                @(Get-SIUplinkMailCodes -Facts $f).Count | Should -Be 0
                $n = @(Get-SIUplinkReportNotes -Facts $f)
                $n.Count | Should -Be 1; $n[0].Rows | Should -Be 3; $n[0].SourceCount | Should -Be 2
            }
        }
        # a report that is NOT complete with that text stays a report item, as before
        $f2 = @(Get-SIReportCauseFacts -Notes @{ R2 = @{ State = 'Unverified'; Why = $why } } -Done @{ R2 = 'Unverified' })
        $f2[0].State | Should -Be 'Deviated'
        @(ConvertTo-SIUplinkReports -Facts $f2 -Version '3.0.0').Count | Should -Be 1
    }
    It 'counts 429 / 502 / 504 answers against the running report' {
        $global:SI_UplinkRetryAnswers = $null
        Add-SIReportRetryAnswer -Message '429 Too Many Requests' -Report 'R'
        Add-SIReportRetryAnswer -Message '502 Bad Gateway' -Report 'R'
        Add-SIReportRetryAnswer -Message 'TaskCanceledException' -Report 'R'
        Add-SIReportRetryAnswer -Message 'Fix syntax errors in your query' -Report 'R'
        $global:SI_UplinkRetryAnswers['R']['429'] | Should -Be 1
        $global:SI_UplinkRetryAnswers['R']['502'] | Should -Be 1
        $global:SI_UplinkRetryAnswers['R']['504'] | Should -Be 1
    }
    It 'Risk Analysis wires it: the notes, the hunting retries, the run context and the mail' {
        $ra = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'))
        $ra | Should -Match "_shared/SI-UplinkCauses\.ps1"
        $ra | Should -Match "NotePropertyName 'ReportCauses'"
        $ra | Should -Match 'Set-RAReportNote -ReportName \(\[string\]\$ReportName\) -Values @\{ StartedUtc'
        # the failure references come right BEFORE the AI section in the mail: the engine hands both to the report mail's
        # builder (RA-ReportMail.ps1), which appends the code section first and the AI section directly after it
        # (one splat, $__mailArgs, for every build of the body -- the Pro protection mail builds it sent-now or kept)
        $ra | Should -Match 'CodeSectionHtml = \$codeSection; AiSectionHtml = \$aiSection'
        foreach ($b in @([regex]::Matches($ra, 'ConvertTo-RAReportMailHtml -Kpi [^\r\n]*'))) { $b.Value | Should -Match '@__mailArgs' }
        $rm = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-ReportMail.ps1'))
        $rm | Should -Match '\.Append\(\$CodeSectionHtml\) \}\s*\r?\n\s*if \("\$AiSectionHtml"\.Trim\(\)\) \{ \[void\]\$c\.Append\(\$AiSectionHtml\)'
        $rm.IndexOf('Append($CodeSectionHtml)') | Should -BeLessThan $rm.IndexOf('Append($AiSectionHtml)')
        # ... and in the rendered mail: the references directly before the AI section, both after the report's figures
        . (Join-Path $script:SIRoot 'engine\_shared\SI-MailLayout.ps1')
        . (Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-ReportMail.ps1')
        $kpi = [pscustomobject]@{ GlobalScore = 72; Band = 'Moderate'; TotalRows = 10; DomainScore = @{ Endpoint = 70; Identity = 80; Azure = 95; PublicIP = 40 }
            SevCount = @{ Critical = 1; High = 2; Medium = 3; Low = 4 }
            SevByDomain = @{ Endpoint = @{ Critical = 1; High = 2; Medium = 3; Low = 4; Total = 10 }; Identity = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Total = 0 }
                             Azure = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Total = 0 }; PublicIP = @{ Critical = 0; High = 0; Medium = 0; Low = 0; Total = 0 } } }
        $mail = ConvertTo-RAReportMailHtml -Kpi $kpi -ReportLabel 'RiskAnalysis_Summary' -TenantTag 'contoso.example' -GeneratedAt '2026-10-17 06:00' -SolutionVersion '3.0.0' `
            -CodeSectionHtml '<p style="margin:0 0 10px 0;">CODE-SECTION-MARK</p>' -AiSectionHtml '<p style="margin:0 0 10px 0;">AI-SECTION-MARK</p>'
        $mail.IndexOf('CODE-SECTION-MARK') | Should -BeGreaterThan $mail.IndexOf('Findings by domain')
        $mail.IndexOf('CODE-SECTION-MARK') | Should -BeLessThan $mail.IndexOf('AI-SECTION-MARK')
        $mail | Should -Match 'CODE-SECTION-MARK</p><p style="margin:0 0 10px 0;">AI-SECTION-MARK' -Because 'nothing comes between the references and the AI section'
        $gh = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-GraphHunting.ps1'))
        $gh | Should -Match 'Add-SIReportRetryAnswer -Message \$msg'
        $ra.IndexOf("NotePropertyName 'ReportCauses'") | Should -BeLessThan $ra.IndexOf('Send-SIRunHealthRow -RunContext $script:_RunHealthCtx -Phase ''End''')
    }
}

Describe 'the heartbeat''s capability probe' {
    It 'Capabilities have the closed keys only; CiColumns are the optional CI columns as ids, at most 40' {
        $la = @([pscustomobject]@{ Kind = 'ok'; Name = '' }, [pscustomobject]@{ Kind = 'sentinel'; Name = '' }, [pscustomobject]@{ Kind = 'col'; Name = 'si_assetid' }) +
              @(1..50 | ForEach-Object { [pscustomobject]@{ Kind = 'col'; Name = ('si_cmdb_field{0:D2}' -f $_) } })
        $p = ConvertFrom-SICapabilityProbe -LaRows $la -HuntRows @([pscustomobject]@{ T = 'xdr' }, [pscustomobject]@{ T = 'mdi' }) `
                -Skus @([pscustomobject]@{ skuPartNumber = 'SPE_E5'; capabilityStatus = 'Enabled'; servicePlans = @([pscustomobject]@{ servicePlanName = 'INTUNE_A' }, [pscustomobject]@{ servicePlanName = 'AAD_PREMIUM_P2' }) },
                        [pscustomobject]@{ skuPartNumber = 'OLD_SKU'; capabilityStatus = 'Suspended'; servicePlans = @() }) -SkusRead
        $c = Get-SIUplinkCausesContract
        foreach ($k in @($p.Capabilities.Keys)) { $c.CapabilityKeys | Should -Contain $k }
        $p.Capabilities['defenderXdr'] | Should -BeTrue
        $p.Capabilities['defenderVulnMgmt'] | Should -BeFalse
        $p.Capabilities['mdi'] | Should -BeTrue
        $p.Capabilities['cmdb'] | Should -BeTrue
        $p.Capabilities['sentinel'] | Should -BeTrue
        $p.Capabilities['intune'] | Should -BeTrue
        $p.Capabilities['entraP2Pim'] | Should -BeTrue
        @($p.CiColumns).Count | Should -Be 40
        $p.CiColumns | Should -Not -Contain 'si-assetid' -Because 'a column every install has is not optional'
        $p.CiColumns[0] | Should -Be 'si-cmdb-field01'
        $p.Licences | Should -Be @('spe-e5')
    }
    It 'what was not read is LEFT OUT, never false by guess; no Defender XDR reads false' {
        $p = ConvertFrom-SICapabilityProbe -LaRows $null -HuntRows $null -Skus $null
        @($p.Capabilities.Keys).Count | Should -Be 0
        $p2 = ConvertFrom-SICapabilityProbe -LaRows $null -HuntRows $null -HuntNotProvisioned
        $p2.Capabilities['defenderXdr'] | Should -BeFalse
        $p2.Capabilities.Contains('dataLake') | Should -BeFalse
    }
    It 'licences that cannot be read (403) give no Licences and grant nothing' {
        $p = Get-SICapabilityProbe -RunQuery { param($k) @([pscustomobject]@{ Kind = 'ok'; Name = '' }) } -RunHunting { param($k) @() } -GraphGet { param($u) throw '403 Forbidden Authorization_RequestDenied' }
        @($p.Licences).Count | Should -Be 0
        $p.Capabilities.Contains('intune') | Should -BeFalse
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-UplinkCauses.ps1'))
        # 3.1.83: case-sensitive -- a Grant-* cmdlet, never the error class 'grant-missing' the run-generic map names
        $src | Should -Not -CMatch 'appRoleAssignments|New-SIAppRoleGrant|\bGrant-[A-Z]' -Because 'no permission is ever added for the licences'
        $src | Should -CMatch "'grant-missing'" -Because 'control: the class name is there, and the guard above does not trip on it'
    }
    It 'the heartbeat says runNow also when nothing could be probed' {
        $script:Posts.Clear(); $global:SI_TelemetryHalted = $null; $global:SI_Telemetry_Enabled = $null
        $dir = Join-Path $TestDrive 'noprobe'; $null = New-Item -ItemType Directory -Force $dir
        $rc = [pscustomobject]@{ RunId = 'r'; Engine = 'endpoint'; ShardIndex = 0; StartedAt = [datetime]'2026-10-15T06:00:00Z' }
        $null = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'success' -AssetCount 1 -Context (New-Ctx -Mode 'identified' -Dir $dir) -Transport $script:StubOk `
            -Now ([datetime]'2026-10-15T07:00:00Z') -HeartbeatCounts { @{} } -CapabilityProbe { throw 'down' }
        $hb = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'heartbeat' })[0]
        @($hb.Capabilities.PSObject.Properties.Name) | Should -Be @('runNow'); $hb.Capabilities.runNow | Should -BeTrue
    }
    It 'the heartbeat carries Capabilities and CiColumns; Licences only when identified' {
        $script:TestProbe = [pscustomobject]@{ Capabilities = [ordered]@{ defenderXdr = $true; cmdb = $false }; CiColumns = @('si-cmdb-id'); Licences = @('spe-e5') }
        foreach ($mode in 'identified', 'anonymous') {
            $script:Posts.Clear(); $global:SI_TelemetryHalted = $null; $global:SI_Telemetry_Enabled = $null
            $dir = Join-Path $TestDrive $mode; $null = New-Item -ItemType Directory -Force $dir
            $rc = [pscustomobject]@{ RunId = 'r'; Engine = 'endpoint'; ShardIndex = 0; StartedAt = [datetime]'2026-10-15T06:00:00Z' }
            $null = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'success' -AssetCount 1 -Context (New-Ctx -Mode $mode -Dir $dir) -Transport $script:StubOk `
                -Now ([datetime]'2026-10-15T07:00:00Z') -HeartbeatCounts { @{} } -CapabilityProbe { $script:TestProbe }
            $hb = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'heartbeat' })[0]
            $hb | Should -Not -BeNullOrEmpty -Because $mode
            $hb.Capabilities.defenderXdr | Should -BeTrue
            $hb.CiColumns | Should -Be @('si-cmdb-id')
            # RUN-NOW-1 point 6: an install with its own key says that it takes an order of a run
            if ($mode -eq 'identified') { $hb.Capabilities.runNow | Should -BeTrue } else { $hb.Capabilities.PSObject.Properties['runNow'] | Should -BeNullOrEmpty }
            if ($mode -eq 'identified') { $hb.Licences | Should -Be @('spe-e5') } else { $hb.PSObject.Properties['Licences'] | Should -BeNullOrEmpty }
        }
    }
}

Describe 'the failure mail links each code''s page' {
    It 'Reference: <code> linked to https://invardia.com/docs/si/errors/<code>/' {
        Get-SIErrorCodeUrl 'si-ra-0103' | Should -Be 'https://invardia.com/docs/si/errors/si-ra-0103/'
        Get-SIErrorCodeUrl 'not a code' | Should -Be ''
        $h = ConvertTo-SIErrorCodeMailHtml -Codes @('si-ra-0103', 'si-ra-0103', 'si-set-0401')
        $h | Should -Match ([regex]::Escape('href="https://invardia.com/docs/si/errors/si-ra-0103/"'))
        $h | Should -Match ([regex]::Escape('href="https://invardia.com/docs/si/errors/si-set-0401/"'))
        ([regex]::Matches($h, 'si-ra-0103/')).Count | Should -Be 1
        ConvertTo-SIErrorCodeMailHtml -Codes @() | Should -Be ''
    }
    It 'the mail''s codes never carry the internal Detail' {
        $codes = @(Get-SIUplinkMailCodes -Facts @(New-Fact 'R1' 'Failed' 'it failed: Password=hunter2 SYN0002'))
        $codes | Should -Be @('si-ra-0103')
        (ConvertTo-SIErrorCodeMailHtml -Codes $codes) | Should -Not -Match 'hunter2|SYN0002'
    }
}

Describe '3.1.88: the cause classes are exactly the framework''s closed list; out of memory is too-large (framework 8.16)' {
    BeforeAll {
        # framework 8.16 UPLINK-CAUSES: the table's list + unclassified, the PIM additions, the two hold classes, force-cancelled;
        # platform-5xx is on Invardia's own not-a-defect list (2026-12-05) -- nothing else
        $script:FrameworkClasses = @('no-data-source', 'missing-column', 'query-defect', 'platform-timeout', 'too-large', 'count-more', 'count-less',
            'settings-unreachable', 'permission', 'missing-licence', 'unclassified', 'customer-config', 'target-missing', 'replication-delay',
            'throttled', 'upstream-error', 'held-for-approval', 'not-converged', 'held-last-good', 'held-too-long', 'force-cancelled', 'platform-5xx',
            # Invardia KNOWN_CAUSE_CLASSES 2026-12-19 (framework UPLINK-CAUSES, #1743)
            'job-time-limit', 'ended-unknown', 'request-failed', 'platform-quota')
    }
    It 'every class SecurityInsight can send is on the framework''s list; out-of-memory is not' {
        $c = Get-SIUplinkCausesContract
        foreach ($k in @($c.CauseClasses)) { $script:FrameworkClasses | Should -Contain $k -Because "$k must be on the closed list" }
        $c.CauseClasses | Should -Not -Contain 'out-of-memory'
        @($c.Severity.Keys) | Should -Not -Contain 'out-of-memory'
        @($c.GenericCodes.Keys) | Should -Not -Contain 'out-of-memory'
        foreach ($v in @($c.RunGenericCodes.Values)) { $script:FrameworkClasses | Should -Contain ([string]$v.CauseClass) }
    }
    It 'every catalogue entry''s class is on the framework''s list (both copies)' {
        $pro = @(Get-Content -LiteralPath (Join-Path $script:SIRoot 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json') -Raw | ConvertFrom-Json)
        foreach ($e in @($script:Catalogue) + @($pro)) { $script:FrameworkClasses | Should -Contain ([string]$e.causeClass) -Because $e.code }
    }
    It 'a run out of memory (the CMDB sync''s step, any engine) is class too-large, its own code kept, the error line in Detail' {
        (Get-SIUplinkCausesContract).RunGenericCodes['out-of-memory'].CauseClass | Should -Be 'too-large'
        Get-SIRunGenericCode -ErrorClass 'out-of-memory' | Should -Be 'si-flow-1217'
        foreach ($code in 'si-flow-1209', 'si-flow-1217', 'si-ra-0303') { @($script:Catalogue | Where-Object code -eq $code)[0].causeClass | Should -Be 'too-large' -Because $code }
        $it = @(ConvertTo-SIUplinkFailureItem -Code 'si-flow-1209' -Job 'flow' -Step 'si-cmdb-sql' -Text "Exception of type 'System.OutOfMemoryException' was thrown." -Identified -Catalogue $script:Catalogue)
        $it.Count | Should -Be 1
        $it[0].CauseClass | Should -Be 'too-large'
        $it[0].Code | Should -Be 'si-flow-1209'
        $it[0].Detail | Should -Match 'OutOfMemoryException'
    }
    It 'a report out of memory: too-large + memory, si-ra-0303, the plain sentence says memory, ranked before a plain too-large' {
        $c = Get-SIReportCause -State 'NotComplete' -Text "Exception of type 'System.OutOfMemoryException' was thrown."
        $c.CauseClass | Should -Be 'too-large'; $c.MissingName | Should -Be 'memory'
        Resolve-SIReportCauseCode -Cause $c | Should -Be 'si-ra-0303'
        $f = New-Fact 'R_Mem' 'NotComplete' "Exception of type 'System.OutOfMemoryException' was thrown."
        Get-SIReportCauseSentence -Fact $f | Should -Match 'holding its rows in memory: Risk Analysis ran out of memory'
        $items = @(ConvertTo-SIUplinkReports -Facts @((New-Fact 'A_Big' 'Failed' 'it failed: Query execution has exceeded the allowed limits'), (New-Fact 'Z_Mem' 'Failed' "Exception of type 'System.OutOfMemoryException' was thrown.")) -Catalogue $script:Catalogue)
        @($items | ForEach-Object Report) | Should -Be @('z-mem', 'a-big')
        Get-SIUplinkCauseSeverity -CauseClass 'too-large' -MissingName 'memory' | Should -Be 3
        Get-SIUplinkCauseSeverity -CauseClass 'too-large' -MissingName '' | Should -Be 7
    }
    It '(review of 3.1.88, B6) a RUN or step out of memory carries MissingName memory too: ranked 3, never 7; another too-large code does not' {
        foreach ($code in 'si-flow-1209', 'si-flow-1217', 'si-ra-0303') {
            $it = @(ConvertTo-SIUplinkFailureItem -Code $code -Job 'flow' -Step 'step' -Text 'x' -Catalogue $script:Catalogue)
            $it[0].MissingName | Should -Be 'memory' -Because $code
            Get-SIUplinkCauseSeverity -CauseClass $it[0].CauseClass -MissingName $it[0].MissingName | Should -Be 3 -Because $code
        }
        # the run-level path: the generic run code of out-of-memory -> an item with memory
        $gen = Get-SIRunGenericCode -ErrorClass 'out-of-memory'
        @(ConvertTo-SIUplinkFailureItem -Code $gen -Job 'flow' -Step 's' -Text 'x' -Catalogue $script:Catalogue)[0].MissingName | Should -Be 'memory'
        # the control: a full database (too-large, si-flow-1218) is not memory
        $db = @(ConvertTo-SIUplinkFailureItem -Code 'si-flow-1218' -Job 'flow' -Step 's' -Text 'x' -Catalogue $script:Catalogue)
        $db[0].CauseClass | Should -Be 'too-large'; $db[0].MissingName | Should -BeNullOrEmpty
    }
}
