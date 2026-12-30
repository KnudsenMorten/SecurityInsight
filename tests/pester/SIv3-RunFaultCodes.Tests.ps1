#Requires -Version 5.1
<#
    2026-11-20 -- EVERY RUN FAULT SECURITYINSIGHT WORDS ITSELF CARRIES A STABLE CODE AND A KNOWN ERROR CLASS (Invardia
    run-monitor alignment gaps DD1CE0D5, 1B60BEDE, 48774ED3, 76E31E82, D38A715D, 83EC46B2, A52FD36A, 523D91A7, B6142C3C;
    framework 8.16: "every product warning needs a stable code and a known error class"). Invardia's run monitor
    (faultCodeOf) takes a fault's code from the first si-<area>-<nnnn> in the run's text, else the ONE code its Reports[]
    items carry; a class 'unknown' or no code opens an alignment gap.
    What must hold (OFFLINE: no network, the sender's transport is a stub):
      * Resolve-SIRunFaultCode: each fault text of those runs -> its catalogue code; an unknown text -> '' (never a guess);
      * every code the rules can give is in the catalogue (both copies), of a CauseClass of the closed list;
      * the run record of such a run: ErrorClass is not 'unknown', the code leads the identified text, and a Reports[] item
        carries it -- once, also beside other items' codes; anonymous: the item, no text;
      * a run whose code is already known (RunContext.FailureCode) keeps it: the rules add nothing.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    $script:SavedEndpointEnv = $env:SI_TELEMETRY_ENDPOINT
    $env:SI_TELEMETRY_ENDPOINT = 'https://127.0.0.1:9/api/uplink/v1/report'
    . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')
    $script:Catalogue = @(Get-Content -LiteralPath (Join-Path $script:SIRoot 'data-model\errors.locked.json') -Raw | ConvertFrom-Json)
    $script:Posts = New-Object System.Collections.Generic.List[object]
    $script:StubOk = { param($Record, $Endpoint, $AccessCode, $TimeoutSec) $script:Posts.Add(($Record | ConvertTo-Json -Depth 8 -Compress | ConvertFrom-Json)); [pscustomobject]@{ Status = 'ok'; Reason = 'accepted' } }
    function script:New-Ctx([string]$Mode = 'identified', [string]$Dir) {
        [pscustomobject]@{ Mode = $Mode; Endpoint = 'https://stub.example.test/report'
                           AccessCode = $(if ($Mode -eq 'anonymous') { 'invardia-community-telemetry-v1' } else { 'inv-TESTKEYabcdefghijklmnopqrstuvwxyz' })
                           Edition = $(if ($Mode -eq 'anonymous') { 'community' } else { 'pro' }); LicenceState = $(if ($Mode -eq 'anonymous') { 'none' } else { 'valid' })
                           Version = '3.0.0.202610151900'; Hosting = 'container'; RuntimeIdentity = 'mi-container'
                           InstallId = $(if ($Mode -eq 'anonymous') { '0f3c9a2e-5b7d-4c1a-9e8f-1a2b3c4d5e6f' } else { '' })
                           TenantId = $(if ($Mode -eq 'anonymous') { '' } else { '7f3e2a10-4b5c-4d6e-8f90-a1b2c3d4e5f6' }); StateDirectory = $Dir; Endpoints = @() }
    }
    function script:Send-Fault([string]$Engine, [string]$Text, [string]$Mode = 'identified', [hashtable]$More = @{}) {
        $script:Posts.Clear(); $global:SI_TelemetryHalted = $null; $global:SI_TelemetryWarned = $null; $global:SI_Telemetry_Enabled = $null
        $global:ReportTemplate = 'RiskAnalysis_Detailed'; $global:SI_RunNoteCodes = $null
        $rc = [pscustomobject]@{ RunId = 'run-1'; Engine = $Engine; ShardIndex = 0; StartedAt = [datetime]'2026-11-20T06:00:00Z'; FailedStep = 'run' }
        foreach ($k in $More.Keys) { $rc | Add-Member -NotePropertyName $k -NotePropertyValue $More[$k] -Force }
        $null = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'success-partial' -ErrorMessage $Text -AssetCount 10 `
            -Context (New-Ctx -Mode $Mode -Dir $TestDrive) -Transport $script:StubOk -Now ([datetime]'2026-11-20T07:00:00Z') -NoHeartbeat
        @($script:Posts | Where-Object { "$($_.Kind)" -eq 'run' })[0]
    }
    $script:Texts = @{
        NoTicketList = 'The vulnerability tickets have no list to be written to, so this run opened, updated and closed nothing. Nothing is lost: the findings are in SecurityInsight, and the first run that has a list handles them. The next update adds SecurityInsight''s own list by itself, unless a person removed it; it can also be added on the Connectors page.'
        OneAsset    = 'the correlation map (SI_ObjectMap_CL) cannot be read: one asset has more rows than one answer of Log Analytics can hold (612,000 row(s), too large to read in one answer). it holds 700,000 row(s), about 110 MB; planned in 9 part(s), 8 read. One Log Analytics answer carries at most 500,000 rows and 64,000,000 bytes. The read is not whole and nothing of it is used.'
        RaUpstream  = "built on incomplete profile data: the newest endpoint profile run ended 'success-partial' -- findings missing from this run are unknown, not resolved"
        CmdbPartial = "partial snapshot -- endpoint: the endpoint run that produced the snapshot ended 'success-partial'. The CIs in the snapshot were created and updated; none of its CIs was counted absent or retired this run (a CI missing from a snapshot that is not complete is unknown, never absent). No action needed: the next complete snapshot counts absences again."
        NotStored   = "SI_Endpoint_Profile_CL: the data collection rule was changed in this run and Azure was not yet storing every column when the rows arrived: this run's values for PrivilegedLogonStatus, Computer are missing. The rows are there; the next run stores these columns."
        CorrWait    = "correlation: Log Analytics has not finished adding the new column 'PrivilegedLogonEvidence' to SI_Endpoint_Profile_CL after 600 s: every read of the table is refused while it names that column. Correlation does not use the column; the next run reads the table again. The service said: Failed to resolve scalar expression named 'PrivilegedLogonEvidence'"
        Settings    = 'SecurityInsight Pro: the settings database srv/db could not be read -- the run stops rather than use other settings. A connection was successfully established with the server, but then an error occurred during the pre-login handshake.'
        TokenExp    = "the prepared view columns failed: Exception calling ""Open"" with ""0"" argument(s): ""Login failed for user '<token-identified principal>'. Token is expired."""
        LaServer    = 'PS>TerminatingError(): "{"error":{"code":"PartialError","message":"There were some errors when processing your query.","details":[{"code":"EngineError","message":"Something went wrong processing your query on the server.","innererror":{"message":"Partial query failure: 0x80131500 (message: ExecuteRemoteSubQuery failure ===> Status(StatusCode=\"Unavailable\"'
    }
}

AfterAll {
    $env:SI_TELEMETRY_ENDPOINT = $script:SavedEndpointEnv
    $global:SI_TelemetryHalted = $null; $global:SI_TelemetryContext = $null; $global:SI_Telemetry_Enabled = $null; $global:SI_RunNoteCodes = $null
}

Describe 'the run-fault rules: each fault text -> its catalogue code' -Tag 'none' {
    It '<Key> -> <Code>' -ForEach @(
        @{ Key = 'RaUpstream'; Code = 'si-ra-0915' }
        @{ Key = 'CmdbPartial'; Code = 'si-cmdb-0703' }
        @{ Key = 'NoTicketList'; Code = 'si-cmdb-0704' }
        @{ Key = 'NotStored'; Code = 'si-col-0506' }
        @{ Key = 'CorrWait'; Code = 'si-col-0506' }
        @{ Key = 'Settings'; Code = 'si-set-0401' }
        @{ Key = 'TokenExp'; Code = 'si-data-1406' }
        @{ Key = 'LaServer'; Code = 'si-la-1701' }
        @{ Key = 'OneAsset'; Code = 'si-la-1702' }
    ) {
        Resolve-SIRunFaultCode -Text $script:Texts[$Key] | Should -Be $Code
        Get-SIErrorClass -Message $script:Texts[$Key] | Should -Not -Be 'unknown'
    }
    It 'a text no rule knows gives no code (never a guess); nothing gives nothing' {
        Resolve-SIRunFaultCode -Text 'something nobody has seen before' | Should -Be ''
        Resolve-SIRunFaultCode -Text '' | Should -Be ''
        Resolve-SIRunFaultCode -Text $null | Should -Be ''
    }
    It 'every code the rules can give is in the catalogue, with a CauseClass of the closed list; the two catalogue copies are the same' {
        $c = Get-SIUplinkCausesContract
        foreach ($r in @(Get-SIRunFaultRules)) {
            $e = @($script:Catalogue | Where-Object code -eq $r.Code)
            $e.Count | Should -Be 1 -Because "$($r.Code) must be in data-model\errors.locked.json, else its item is dropped"
            $c.CauseClasses | Should -Contain $e[0].causeClass
        }
        @(Get-SIRunFaultRules).Count | Should -BeGreaterOrEqual 6 -Because 'the rules were read, or this test checks nothing'
        (Get-FileHash (Join-Path $script:SIRoot 'data-model\errors.locked.json')).Hash | Should -Be (Get-FileHash (Join-Path $script:SIRoot 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json')).Hash
    }
}

Describe 'si-cmdb-0704: the vulnerability tickets have no list to be written to' {
    It 'the ticket step says it in plain words, with no name of a program setting, and the code finds that text' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\asset-cmdb\Invoke-SIVulnLoop.ps1'))
        $said = [regex]::Match($src, 'throw \("(The vulnerability tickets have no list[^"]+)"').Groups[1].Value
        $said.Replace('{0}', '') | Should -BeExactly $script:Texts.NoTicketList
        $said | Should -Not -Match 'SI_|\$global|connector registry'
        Resolve-SIRunFaultCode -Text ($said -f " The list that was asked for, 'x', is not one it knows (Sql or ServiceNow).") | Should -Be 'si-cmdb-0704'
    }
    It 'the catalogue: what happened, that nothing is lost, who does what; on the uplink its own code, never the general one for a missing setting' {
        $e = @($script:Catalogue | Where-Object code -eq 'si-cmdb-0704')[0]
        $e.causeClass | Should -Be 'customer-config'; $e.whoActs | Should -Be 'customer'; $e.priority | Should -Be 'P2'; $e.opensTicket | Should -BeFalse; $e.action | Should -Be 'customer'
        $e.customerText | Should -BeExactly 'SecurityInsight keeps its vulnerability tickets in a list of its own. This installation has no such list, so the run opened, updated and closed no ticket. Nothing is lost: the findings are in SecurityInsight, and the first run that has a list handles them. The next update adds the list by itself, unless a person removed it.'
        Get-SIErrorClass -Message $script:Texts.NoTicketList | Should -Be 'config-missing'
        $r = Send-Fault -Engine 'asset-vulnerabilities' -Text $script:Texts.NoTicketList
        $r.ErrorText | Should -Match '^si-cmdb-0704: '
        @($r.Reports | ForEach-Object Code) | Should -Contain 'si-cmdb-0704'
        @($r.Reports | ForEach-Object Code) | Should -Not -Contain 'si-flow-1219'
    }
}

Describe 'si-la-1702: one asset has more rows than one answer of Log Analytics can hold' {
    It 'the catalogue says what happened, that nothing was left out silently, that repeating does not help, and that support looks; it opens a ticket' {
        $e = @($script:Catalogue | Where-Object code -eq 'si-la-1702')[0]
        $e.causeClass | Should -Be 'too-large'; $e.whoActs | Should -Be 'support'; $e.priority | Should -Be 'P2'; $e.opensTicket | Should -BeTrue; $e.action | Should -Be 'support'; $e.waitForFix | Should -BeFalse
        $e.customerText | Should -Match 'one asset has more rows than one answer of Log Analytics can hold'
        $e.customerText | Should -Match 'Nothing was left out silently'
        $e.customerText | Should -Match 'Running it again gives the same result'
        $e.customerText | Should -Match 'support has been told and has to look into it'
        $e.customerText | Should -Not -Match '(?i)next run'
    }
    It 'its class is too-large -- never the platform family, so never its generic code si-flow-1213, also with the service''s words for a failure on its side' {
        foreach ($t in $script:Texts.OneAsset, ($script:Texts.OneAsset + ' ' + $script:Texts.LaServer)) {
            Get-SIErrorClass -Message $t | Should -Be 'too-large'
            Get-SIRunGenericCode -ErrorClass (Get-SIErrorClass -Message $t) -Text $t | Should -Be ''
            Resolve-SIRunFaultCode -Text $t | Should -Be 'si-la-1702'
            @(Get-SIRunFaultCodes -Text $t) | Should -Not -Contain 'si-flow-1213'
        }
        @(Get-SIErrorClasses) | Should -Contain 'too-large'
        (@($script:Catalogue | Where-Object code -eq 'si-la-1702')[0]).causeClass | Should -Be 'too-large'
        $r = Send-Fault -Engine 'asset-datasync' -Text $script:Texts.OneAsset
        $r.ErrorClass | Should -Be 'kql-query-defect' -Because '#1743 (1): on the wire too-large is only Azure''s out of memory; SI''s own read that asked too much is its query to fix'
        @($r.Reports | ForEach-Object Code) | Should -Not -Contain 'si-flow-1213'
    }
    It 'on the uplink: the code in front, also when the service''s own words for a failure on its side are in the text' {
        $r = Send-Fault -Engine 'asset-datasync' -Text $script:Texts.OneAsset
        @($r.Reports | ForEach-Object Code)[0] | Should -Be 'si-la-1702'
        ([regex]::Match([string]$r.ErrorText, '\bsi-[a-z]+-[0-9]{4}\b')).Value | Should -Be 'si-la-1702'
        Resolve-SIRunFaultCode -Text ($script:Texts.OneAsset + ' ' + $script:Texts.LaServer) | Should -Be 'si-la-1702'
    }
}

Describe '3.1.83: the step-failure, run-generic and discovery codes in the catalogue' {
    BeforeAll {
        # who / priority / ticket / action / class / generic of each new entry (review round 2; si-flow-1210 as Invardia ruled)
        $script:Want = [ordered]@{
            'si-col-0507'  = @{ Class = 'held-last-good'; Who = 'support'; Pri = 'P3'; Ticket = $false; Action = 'support'; Generic = $false }
            'si-col-0508'  = @{ Class = 'held-too-long'; Who = 'support'; Pri = 'P2'; Ticket = $true; Action = 'support'; Generic = $false }
            'si-flow-1208' = @{ Class = 'unclassified'; Who = 'support'; Pri = 'P2'; Ticket = $true; Action = 'support'; Generic = $false }
            'si-flow-1209' = @{ Class = 'too-large'; Who = 'support'; Pri = 'P2'; Ticket = $true; Action = 'support'; Generic = $false }
            'si-flow-1210' = @{ Class = 'platform-5xx'; Who = 'support'; Pri = 'P3'; Ticket = $false; Action = 'support'; Generic = $false }
            'si-flow-1211' = @{ Class = 'permission'; Who = 'customer'; Pri = 'P2'; Ticket = $false; Action = 'customer'; Generic = $true }
            'si-flow-1212' = @{ Class = 'settings-unreachable'; Who = 'support'; Pri = 'P2'; Ticket = $true; Action = 'support'; Generic = $true }
            'si-flow-1213' = @{ Class = 'platform-5xx'; Who = 'support'; Pri = 'P3'; Ticket = $false; Action = 'support'; Generic = $true }
            'si-flow-1214' = @{ Class = 'no-data-source'; Who = 'nobody'; Pri = 'P4'; Ticket = $false; Action = 'none'; Generic = $true }
            'si-flow-1215' = @{ Class = 'query-defect'; Who = 'support'; Pri = 'P2'; Ticket = $true; Action = 'support'; Generic = $true }
            'si-flow-1216' = @{ Class = 'count-less'; Who = 'support'; Pri = 'P2'; Ticket = $true; Action = 'support'; Generic = $true }
            'si-flow-1217' = @{ Class = 'too-large'; Who = 'support'; Pri = 'P2'; Ticket = $true; Action = 'support'; Generic = $true }
            'si-flow-1218' = @{ Class = 'too-large'; Who = 'support'; Pri = 'P1'; Ticket = $true; Action = 'support'; Generic = $true }
            'si-flow-1219' = @{ Class = 'customer-config'; Who = 'customer'; Pri = 'P2'; Ticket = $false; Action = 'customer'; Generic = $true }
            'si-flow-1220' = @{ Class = 'job-time-limit'; Who = 'support'; Pri = 'P2'; Ticket = $true; Action = 'support'; Generic = $false }
            'si-flow-1221' = @{ Class = 'missing-column'; Who = 'support'; Pri = 'P2'; Ticket = $true; Action = 'support'; Generic = $true }
            'si-mail-1105' = @{ Class = 'customer-config'; Who = 'customer'; Pri = 'P2'; Ticket = $false; Action = 'customer'; Generic = $false }
        }
        # THE CUSTOMER TEXTS, pinned word for word (reviewer B's wording where B gave it)
        $script:Texts83 = @{
            'si-col-0507'  = 'One source of a collection could not be read in full this run. Nothing that source holds is treated as removed: for its objects, SecurityInsight keeps what the last complete read found. The next run reads the source again.'
            'si-col-0508'  = 'One source of a collection could not be read in full for three or more runs in a row. Nothing that source holds is treated as removed: for its objects, SecurityInsight keeps what the last complete read found. SecurityInsight support has been told and looks into it; nothing has to be done in your environment.'
            'si-flow-1208' = 'One step of the pipeline failed in this run for a reason SecurityInsight does not recognise yet. SecurityInsight support has been told and looks into it; nothing has to be done in your environment.'
            'si-flow-1209' = 'One step of the pipeline ran out of memory and stopped before it finished. SecurityInsight support has been told and looks at the size of that step''s job; nothing has to be done in your environment unless support asks you to change a size you set yourself.'
            'si-flow-1210' = 'Azure did not start the container of one pipeline step, also not when SecurityInsight started it again. This is usually a short problem on Azure''s side; the next run starts the step again, and nothing has to be done in your environment. If it happens run after run, SecurityInsight support looks into it.'
            'si-flow-1211' = 'One run of SecurityInsight was refused access to data or a resource it reads or writes. The run''s log names the call that was refused. Usually SecurityInsight''s identity is missing a permission: Get Started > Permissions lists what it needs, and the setup script grants what is missing. If everything listed there is granted and the refusal stays, contact SecurityInsight support.'
            'si-flow-1212' = 'One run of SecurityInsight could not sign in to its own database. SecurityInsight support has been told and looks into it; nothing has to be done in your environment.'
            'si-flow-1213' = 'A service that one run of SecurityInsight uses failed or did not answer in time. This is usually a short problem on that service''s side; the next run tries again, and nothing has to be done in your environment. If it happens run after run, SecurityInsight support looks into it.'
            'si-flow-1214' = 'One run of SecurityInsight read a Microsoft data table that does not exist in this tenant (for example the table of a Microsoft product that is not in use), so that read had nothing to read. Nothing has to be done in your environment.'
            'si-flow-1215' = 'One run of SecurityInsight could not finish a read because the service did not accept one of SecurityInsight''s queries. SecurityInsight support has been told and looks into it; nothing has to be done in your environment.'
            'si-flow-1216' = 'One run of SecurityInsight could not store all of its rows in the installation''s Log Analytics workspace: the workspace''s data intake refused or did not keep some of them. SecurityInsight support has been told and looks into it; nothing has to be done in your environment.'
            'si-flow-1217' = 'One run of SecurityInsight ran out of memory and stopped before it finished. SecurityInsight support has been told and looks at the size of its job; nothing has to be done in your environment unless support asks you to change a size you set yourself.'
            'si-flow-1218' = 'SecurityInsight''s database ran out of space, so one run could not write all of its data. SecurityInsight support has been told and looks into it.'
            'si-flow-1219' = 'One run of SecurityInsight stopped because a setting it needs is missing or not valid. The run''s log names the setting. Check that setting with the setup script; if it is set as it should be, contact SecurityInsight support with the run''s log.'
            'si-flow-1220' = 'One step of the pipeline ran until the longest time its job may run, and Azure stopped it before it finished. SecurityInsight support has been told and looks into it; nothing has to be done in your environment.'
            'si-flow-1221' = 'One run of SecurityInsight read one of its own data tables, and that table does not exist in this installation''s Log Analytics workspace. SecurityInsight support has been told and looks into it; nothing has to be done in your environment.'
            'si-mail-1105' = 'Mail is switched on but not set up completely, or no one is set to receive it (Reports and alerts), so this run''s report was not mailed. The reports were built as usual and are in SecurityInsight; the run''s log names what is missing. Set up mail on Settings > E-mail > Set up mail or with the mail setup script; the next run then mails as usual.'
        }
        # the support / customer step texts reviewer B gave word for word
        $script:Steps83 = @{
            'si-flow-1211' = 'Open Get Started > Permissions and grant what it lists with the setup script. The next run uses the permission. If nothing is missing there, contact SecurityInsight support with the run''s log.'
            'si-flow-1218' = 'Read the run''s log for which space ran out: the database''s own size (check its size and maximum with the Support app; raise the maximum or free space, as for si-data-1404) or its temporary space (tempdb: the statement that filled it has to use less).'
            # B's sentence with its last claim made true: the run limit is 7 days unless set shorter or refused (SI-ContainerConfig.ps1 Get-SIJobRunLimit)
            'si-flow-1220' = 'Read the step''s run log for how far it got and what took the time. Check the job''s run limit first: every update sets it to 7 days, unless a shorter limit was set for the job (SI_Bootstrap_ReplicaTimeout_<Engine>) or Azure refused it; at 7 days the step''s work has to be made smaller or split.'
        }
        $script:GenericOnSaved = $null
    }
    It 'each is there once, with si-flow-1207''s field set (+ "generic": true on a generic run code), its class / who / priority / ticket / action' {
        $ref = @($script:Catalogue | Where-Object code -eq 'si-flow-1207')
        $ref.Count | Should -Be 1
        $c = Get-SIUplinkCausesContract
        foreach ($k in $script:Want.Keys) {
            $e = @($script:Catalogue | Where-Object code -eq $k)
            $e.Count | Should -Be 1 -Because "$k exactly once"
            $fields = @($ref[0].PSObject.Properties.Name); if ($script:Want[$k].Generic) { $fields += 'generic' }
            @($e[0].PSObject.Properties.Name) | Should -Be $fields -Because "$k has si-flow-1207's field set"
            if ($script:Want[$k].Generic) { $e[0].generic | Should -BeTrue -Because $k }
            $e[0].causeClass | Should -Be $script:Want[$k].Class -Because $k
            $c.CauseClasses | Should -Contain $e[0].causeClass
            $c.Actions | Should -Contain $e[0].action
            $e[0].whoActs | Should -Be $script:Want[$k].Who -Because $k
            $e[0].priority | Should -Be $script:Want[$k].Pri -Because $k
            $e[0].opensTicket | Should -Be $script:Want[$k].Ticket -Because $k
            $e[0].action | Should -Be $script:Want[$k].Action -Because $k
            # the wire field Reports[] is internal; the plain word 'reports' and the page name 'Reports and alerts' are customer words (3.1.83 mail lane, review round 1)
            $e[0].customerText | Should -Not -Match '(?i)\b(step-unclassified|job-failed|never-started|FailureCode|Invardia|caj-si|ErrorClass|causeClass)\b' -Because 'customer words carry no internal terms'
            $e[0].customerText | Should -Not -MatchExactly '\bReports\b(?! and alerts)|Reports\[\]' -Because 'the wire field is internal'
            @($e[0].steps).Count | Should -BeGreaterThan 0
            $e[0].since | Should -Be '3.1.83'
        }
        # the generic run codes are exactly the codes marked generic -- and, since 3.1.121, the two catch-all codes of a REPORT
        # whose different faults shared one fix request (si-ra-0900, si-ra-0904)
        $gen = @($c.RunGenericCodes.Values | ForEach-Object { $_.Code }) + $c.OwnTableGeneric.Code + 'si-ra-0900' + 'si-ra-0904' | Sort-Object -Unique
        @($script:Catalogue | Where-Object { $_.PSObject.Properties['generic'] } | ForEach-Object code | Sort-Object) | Should -Be @($gen)
        # in order: the flow codes right after si-flow-1207, the collection codes right after si-col-0506
        $codes = @($script:Catalogue | ForEach-Object code)
        $i = [array]::IndexOf($codes, 'si-flow-1207')
        @($codes[($i + 1)..($i + 14)]) | Should -Be @('si-flow-1208', 'si-flow-1209', 'si-flow-1210', 'si-flow-1211', 'si-flow-1212', 'si-flow-1213', 'si-flow-1214', 'si-flow-1215', 'si-flow-1216', 'si-flow-1217', 'si-flow-1218', 'si-flow-1219', 'si-flow-1220', 'si-flow-1221')
        $codes[[array]::IndexOf($codes, 'si-mail-1104') + 1] | Should -Be 'si-mail-1105'
        $j = [array]::IndexOf($codes, 'si-col-0506')
        @($codes[($j + 1)..($j + 2)]) | Should -Be @('si-col-0507', 'si-col-0508')
        @($codes | Select-Object -Unique).Count | Should -Be $codes.Count -Because 'a code is never reused'
        # the two copies are byte for byte the same
        (Get-FileHash (Join-Path $script:SIRoot 'data-model\errors.locked.json')).Hash | Should -Be (Get-FileHash (Join-Path $script:SIRoot 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json')).Hash
    }
    It 'the customer text of <_> is exactly the reviewed one' -ForEach @('si-col-0507', 'si-col-0508', 'si-flow-1208', 'si-flow-1209', 'si-flow-1210', 'si-flow-1211', 'si-flow-1212', 'si-flow-1213', 'si-flow-1214', 'si-flow-1215', 'si-flow-1216', 'si-flow-1217', 'si-flow-1218', 'si-flow-1219', 'si-flow-1220', 'si-flow-1221', 'si-mail-1105') {
        $code = $_
        (@($script:Catalogue | Where-Object code -eq $code))[0].customerText | Should -BeExactly $script:Texts83[$code]
    }
    It 'the step texts reviewer B gave are word for word; si-flow-1220''s run-limit claim is the code''s (7 days, Get-SIJobRunLimit)' {
        foreach ($k in $script:Steps83.Keys) { (@($script:Catalogue | Where-Object code -eq $k))[0].steps[0].text | Should -BeExactly $script:Steps83[$k] -Because $k }
        $cc = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\_shared\SI-ContainerConfig.ps1'))
        [regex]::Match($cc, '(?s)function Get-SIJobRunLimit \{.*?\n\s+(\d+)\r?\n\}').Groups[1].Value | Should -Be '604800' -Because '7 days, as the step text says'
        (@($script:Catalogue | Where-Object code -eq 'si-flow-1220'))[0].title | Should -BeExactly 'A step ran until its job''s run limit'
    }
    It 'the internal notes say what 1210 / 1213 rely on, and every generic RUN code says it is behind the switch' {
        foreach ($k in 'si-flow-1210', 'si-flow-1213') { (@($script:Catalogue | Where-Object code -eq $k))[0].internalNote | Should -Match 'RELIES on Invardia''s platform-5xx change' -Because $k }
        foreach ($e in @($script:Catalogue | Where-Object { $_.PSObject.Properties['generic'] -and $_.code -notin 'si-ra-0900', 'si-ra-0904' })) { $e.internalNote | Should -Match 'SendRunGenericCodes is on' -Because $e.code }
    }
    It 'each item can be built (the mapper drops a code the catalogue cannot give)' {
        foreach ($k in $script:Want.Keys) {
            $it = @(ConvertTo-SIUplinkFailureItem -Code $k -Job 'flow' -Step 'asset-correlation' -Text 'x' -Catalogue $script:Catalogue)
            $it.Count | Should -Be 1 -Because $k
            $it[0].Code | Should -Be $k
            $it[0].CauseClass | Should -Be $script:Want[$k].Class
        }
    }
    It 'platform-5xx and customer-config are on SI''s CauseClasses with a severity and a generic code of their class (Invardia''s not-a-defect classes)' {
        $c = Get-SIUplinkCausesContract
        foreach ($k in 'platform-5xx', 'customer-config') {
            $c.CauseClasses | Should -Contain $k
            $c.Severity[$k] | Should -BeGreaterThan 0
        }
        $c.GenericCodes['platform-5xx'] | Should -Be 'si-flow-1210'
        $c.GenericCodes['customer-config'] | Should -Be 'si-flow-1219'
    }
    It 'path g: every class of RunGenericCodes is on the closed ErrorClass list and gives a catalogue code of its CauseClass; the left-out classes give none' {
        $c = Get-SIUplinkCausesContract
        @($c.RunGenericCodes.Keys).Count | Should -BeGreaterThan 10
        foreach ($k in @($c.RunGenericCodes.Keys)) {
            @(Get-SIErrorClasses) | Should -Contain $k
            $code = Get-SIRunGenericCode -ErrorClass $k
            $e = @($script:Catalogue | Where-Object code -eq $code)
            $e.Count | Should -Be 1 -Because "$k -> $code"
            $e[0].causeClass | Should -Be $c.RunGenericCodes[$k].CauseClass
        }
        foreach ($k in 'unknown', 'throttled', 'guard-refused', 'licence-invalid', 'ai-error', 'graph-401', 'platform-timeout', 'step-unclassified', 'force-cancelled', '') {
            Get-SIRunGenericCode -ErrorClass $k | Should -Be '' -Because "'$k' is left out on purpose"
        }
        Get-SIRunGenericCode -ErrorClass 'graph-403' | Should -Be 'si-flow-1211'
        # review round 2: the customer's configuration is never support's settings code; sql-login keeps it
        Get-SIRunGenericCode -ErrorClass 'config-missing' | Should -Be 'si-flow-1219'
        Get-SIRunGenericCode -ErrorClass 'settings-error' | Should -Be 'si-flow-1219'
        Get-SIRunGenericCode -ErrorClass 'sql-login' | Should -Be 'si-flow-1212'
        # review round 2: one of SecurityInsight's own tables is a fix request, a Microsoft table is information
        Get-SIRunGenericCode -ErrorClass 'table-missing' -Text "'union' operator: Failed to resolve table expression named 'SI_Endpoint_Profile_CL'" | Should -Be 'si-flow-1221'
        Get-SIRunGenericCode -ErrorClass 'table-missing' -Text "Table 'DeviceTvmSoftwareInventory' not present in this tenant's advanced hunting schema." | Should -Be 'si-flow-1214'
    }
    It 'R1 / #1624: the generic run codes are behind ONE switch, ON by default (Invardia''s generic splitting is live)' {
        (Get-SIUplinkCausesContract).SendRunGenericCodes | Should -BeTrue
        Test-SIRunGenericCodesOn | Should -BeTrue
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1'))
        $src | Should -Match ([regex]::Escape('if ((Test-SIRunGenericCodesOn) -and -not $anon -and $exit -ne ''success''')) -Because '#1624: identified only'
    }
}

Describe '3.1.83: a discovery source that did not complete has its own code (si-col-0507; si-col-0508 from 3 in a row)' {
    BeforeAll {
        $script:LiveDiscover = 'Discover: INCOMPLETE -- discovery source ''EntraServicePrincipals'' did not complete (Cannot convert value "2147483648" to type "System.Int32". Error: "Value was either too large or too small for an Int32.") -- 3964 assets in 1 part(s), streamed'
        . (Join-Path $script:SIRoot 'engine\_shared\SI-SourceStreak.ps1')
        # the #902 hold fields go out on every confirmed ring; the test context names no ring, so the switch says on
        $script:HoldSwitchSaved = $global:SI_Uplink_SendHoldFields; $global:SI_Uplink_SendHoldFields = 'on'
    }
    AfterAll { $global:SI_Uplink_SendHoldFields = $script:HoldSwitchSaved }
    AfterEach { $global:SI_SourceHolds = $null }
    It 'the live text -> si-col-0507; the out-of-memory stop keeps si-col-0501 (no rule of this one)' {
        Resolve-SIRunFaultCode -Text $script:LiveDiscover | Should -Be 'si-col-0507'
        # a source that answered in part (the sentence Invoke-Discover.ps1 writes since 3.1.134) carries the same code
        Resolve-SIRunFaultCode -Text "Discover: INCOMPLETE -- discovery source 'MDE' was not read whole (its answer stopped after 10000 machine(s): HTTP 503) -- 10000 assets in 1 part(s), streamed" | Should -Be 'si-col-0507'
        Resolve-SIRunFaultCode -Text "The discovery source 'EntraUsers' did not complete (si-col-0501: out of memory) -- this identity collection is NOT COMPLETE and stays on its last good collection: x" | Should -Be ''
    }
    It 'review round 2: the rule is LAST -- a specific code its reason carries stays first, si-col-0507 is the second item' {
        $t = "Discover: INCOMPLETE -- discovery source 'EntraUsers' did not complete (SecurityInsight Pro: the settings database srv/db could not be read -- the run stops) -- 10 assets in 1 part(s), streamed"
        @(Get-SIRunFaultCodes -Text $t) | Should -Be @('si-set-0401', 'si-col-0507')
        Resolve-SIRunFaultCode -Text $t | Should -Be 'si-set-0401'
        (@(Get-SIRunFaultRules))[-1].Code | Should -Be 'si-col-0507'
        $r = Send-Fault -Engine 'identity' -Text $t
        $r.ErrorText | Should -Match '^si-set-0401: '
        @($r.Reports | ForEach-Object Code) | Should -Be @('si-set-0401', 'si-col-0507')
    }
    It 'the run record: the code first in the identified text and ONE item si-col-0507 / held-last-good with HeldRuns; anonymous: the item, no text' {
        $global:SI_SourceHolds = @([pscustomobject]@{ Source = 'EntraServicePrincipals'; HeldRuns = 1; Since = ''; Known = $true })
        $r = Send-Fault -Engine 'identity' -Text $script:LiveDiscover
        $r.ErrorText | Should -Match '^si-col-0507: Discover: INCOMPLETE'
        @($r.Reports | Where-Object { $_ }).Count | Should -Be 1
        @($r.Reports)[0].Code | Should -Be 'si-col-0507'
        @($r.Reports)[0].CauseClass | Should -Be 'held-last-good'
        @($r.Reports)[0].Held | Should -BeTrue
        @($r.Reports)[0].HeldRuns | Should -Be 1
        $a = Send-Fault -Engine 'identity' -Text $script:LiveDiscover -Mode 'anonymous'
        $a.PSObject.Properties['ErrorText'] | Should -BeNullOrEmpty
        @($a.Reports | ForEach-Object Code) | Should -Be @('si-col-0507')
    }
    It 'R2: <Runs> collection(s) in a row -> <Code> / <Class>, HeldRuns <Runs>' -ForEach @(
        @{ Runs = 1; Code = 'si-col-0507'; Class = 'held-last-good' }
        @{ Runs = 2; Code = 'si-col-0507'; Class = 'held-last-good' }
        @{ Runs = 3; Code = 'si-col-0508'; Class = 'held-too-long' }
        @{ Runs = 4; Code = 'si-col-0508'; Class = 'held-too-long' }
    ) {
        Get-SISourceHoldCode -HeldRuns $Runs | Should -Be $Code
        $global:SI_SourceHolds = @([pscustomobject]@{ Source = 'EntraServicePrincipals'; HeldRuns = $Runs; Since = '2026-12-01T00:00:00Z'; Known = $true })
        $r = Send-Fault -Engine 'identity' -Text $script:LiveDiscover
        $r.ErrorText | Should -Match ('^{0}: ' -f $Code)
        @($r.Reports | ForEach-Object Code) | Should -Be @($Code)
        @($r.Reports)[0].CauseClass | Should -Be $Class
        @($r.Reports)[0].HeldRuns | Should -Be $Runs
    }
    It 'R2: the count -- 1, 2, 3 collections in a row, a complete read starts it again, another source is kept, nothing known = 1' {
        $box = @{ v = '' }
        $rd = { param($n) $box.v }.GetNewClosure(); $wr = { param($n, $v) $box.v = $v }.GetNewClosure()
        foreach ($want in 1, 2, 3) {
            $h = Invoke-SISourceStreakUpdate -Engine 'identity' -Incomplete @('EntraServicePrincipals') -Complete @('EntraUsers') -Read $rd -Write $wr -NowUtc ([datetime]'2026-12-05T06:00:00Z') -Log { }
            @($h)[0].HeldRuns | Should -Be $want
            @($global:SI_SourceHolds)[0].HeldRuns | Should -Be $want
            @($global:SI_SourceHolds)[0].Known | Should -BeTrue
        }
        $box.v | Should -Match '"EntraServicePrincipals":\{"runs":3,"since":"2026-12-05T06:00:00Z"\}'
        # another source failing once is counted on its own; the first one is kept
        $h = Invoke-SISourceStreakUpdate -Engine 'identity' -Incomplete @('EntraGroups') -Complete @() -Read $rd -Write $wr -Log { }
        @($h)[0].HeldRuns | Should -Be 1
        $box.v | Should -Match '"EntraServicePrincipals":\{"runs":3'
        # the source completes: its count starts again
        $h = Invoke-SISourceStreakUpdate -Engine 'identity' -Incomplete @() -Complete @('EntraServicePrincipals') -Read $rd -Write $wr -Log { }
        @($h).Count | Should -Be 0
        $box.v | Should -Not -Match 'EntraServicePrincipals'
        $h = Invoke-SISourceStreakUpdate -Engine 'identity' -Incomplete @('EntraServicePrincipals') -Complete @() -Read $rd -Write $wr -Log { }
        @($h)[0].HeldRuns | Should -Be 1 -Because 'after a complete read the count starts again'
        # no store (Community) / a read that fails: 1, not known, never escalated
        $saved = $global:SI_ProSettingsStore; $global:SI_ProSettingsStore = $null
        try { $h = Invoke-SISourceStreakUpdate -Engine 'identity' -Incomplete @('X') -Log { } } finally { $global:SI_ProSettingsStore = $saved }
        @($h)[0].HeldRuns | Should -Be 1; @($h)[0].Known | Should -BeFalse
        $h = Invoke-SISourceStreakUpdate -Engine 'identity' -Incomplete @('X') -Read { throw 'down' } -Write $wr -Log { }
        @($h)[0].HeldRuns | Should -Be 1; @($h)[0].Known | Should -BeFalse
        Get-SISourceStreakName -Engine 'Identity' | Should -Be 'SourceStreak:identity'
    }
    It 'R2: the count goes through the run''s Pro store (cfg.InstallState ''SourceStreak:<engine>'', the read and ONE write statement)' {
        $calls = New-Object System.Collections.Generic.List[object]
        $store = [pscustomobject]@{ Invoke = { param($sql, $p, $mode) $calls.Add([pscustomobject]@{ Sql = $sql; P = $p; Mode = $mode }); if ($mode -eq 'reader') { @([pscustomobject]@{ Value = '{"EntraServicePrincipals":{"runs":2,"since":"2026-12-03T06:00:00Z"}}' }) } }.GetNewClosure() }
        $h = Invoke-SISourceStreakUpdate -Engine 'identity' -Incomplete @('EntraServicePrincipals') -Store $store -Log { }
        @($h)[0].HeldRuns | Should -Be 3
        @($h)[0].Since | Should -Be '2026-12-03T06:00:00Z'
        $calls.Count | Should -Be 2
        $calls[0].Mode | Should -Be 'reader'; $calls[0].P.Name | Should -Be 'SourceStreak:identity'
        $calls[1].Mode | Should -Be 'nonquery'; $calls[1].Sql | Should -Match 'UPDLOCK, HOLDLOCK'
        $calls[1].P.Value | Should -Match '"runs":3'
    }
    It 'R2 wiring: Invoke-Discover counts the sources that threw and the ones that completed, after the sources, never failing the collection' {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\asset-profiling\stages\Invoke-Discover.ps1'))
        $src | Should -Match ([regex]::Escape('$srcFailed.Add([string]$pair.Name)'))
        $src | Should -Match ([regex]::Escape('if (-not $srcFailed.Contains([string]$pair.Name)) { $srcDone.Add([string]$pair.Name) }'))
        $src | Should -Match ([regex]::Escape('Invoke-SISourceStreakUpdate -Engine ([string]$RunContext.Engine) -Incomplete $srcFailed.ToArray() -Complete $srcDone.ToArray()'))
        # the not-in-tenant source counts as complete (there is nothing to read)
        $src | Should -Match '(?s)\$perSourceCounts\[\$pair\.Name\] = 0\s+\$srcDone\.Add\(\[string\]\$pair\.Name\)\s+continue'
    }
}

Describe '3.1.83 path g: a run with a KNOWN class and no code carries the generic code of its CauseClass (switch ON)' {
    BeforeAll { $script:GenericOnSaved = (Get-SIUplinkCausesContract).SendRunGenericCodes; (Get-SIUplinkCausesContract).SendRunGenericCodes = $true }
    AfterAll { (Get-SIUplinkCausesContract).SendRunGenericCodes = $script:GenericOnSaved }
    It 'a refused Graph call -> graph-403 and ONE item si-flow-1211 / permission' {
        $r = Send-Fault -Engine 'identity' -Text 'GET https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments: The remote server returned an error: (403) Forbidden.'
        $r.ErrorClass | Should -Be 'graph-403'
        @($r.Reports | ForEach-Object Code) | Should -Be @('si-flow-1211')
        @($r.Reports)[0].CauseClass | Should -Be 'permission'
        @($r.Reports)[0].Action | Should -Be 'customer'
    }
    It 'a service unavailable -> platform-5xx and ONE item si-flow-1213 (identified; #1624: an anonymous record carries none); a TIMEOUT gets no generic item (it stays a fix request)' {
        $r = Send-Fault -Engine 'endpoint' -Text 'The remote server returned an error: (503) Server Unavailable.'
        $r.ErrorClass | Should -Be 'platform-5xx'
        @($r.Reports | ForEach-Object Code) | Should -Be @('si-flow-1213')
        @($r.Reports)[0].CauseClass | Should -Be 'platform-5xx'
        @((Send-Fault -Engine 'endpoint' -Text 'The remote server returned an error: (503) Server Unavailable.' -Mode 'anonymous').Reports | Where-Object { $_ } | ForEach-Object Code) | Should -BeNullOrEmpty -Because '#1624: anonymous Community sends no generic item'
        $t = Send-Fault -Engine 'endpoint' -Text 'The operation has timed out.'
        $t.ErrorClass | Should -Be 'platform-timeout'
        @($t.Reports | Where-Object { $_ }).Count | Should -Be 0
    }
    It 'a missing setting -> si-flow-1219 / customer-config, action customer; a query defect -> si-flow-1215; out of memory -> si-flow-1217' {
        $s = Send-Fault -Engine 'endpoint' -Text "Cannot bind argument to parameter 'WorkspaceId' because it is an empty string."
        $s.ErrorClass | Should -Be 'config-missing'
        @($s.Reports | ForEach-Object Code) | Should -Be @('si-flow-1219')
        @($s.Reports)[0].CauseClass | Should -Be 'customer-config'
        @($s.Reports)[0].Action | Should -Be 'customer'
        @((Send-Fault -Engine 'endpoint' -Text "'where' operator: Failed to resolve scalar expression named 'Foo' -- Fix semantic errors in your query").Reports | ForEach-Object Code) | Should -Be @('si-flow-1215')
        @((Send-Fault -Engine 'endpoint' -Text "Exception of type 'System.OutOfMemoryException' was thrown.").Reports | ForEach-Object Code) | Should -Be @('si-flow-1217')
    }
    It 'review round 2: a discovery source''s code does not suppress the reason''s own generic code (a second item)' {
        $t = "Discover: INCOMPLETE -- discovery source 'EntraUsers' did not complete (GET https://graph.microsoft.com/v1.0/users: The remote server returned an error: (403) Forbidden.) -- 10 assets in 1 part(s), streamed"
        $r = Send-Fault -Engine 'identity' -Text $t
        $r.ErrorClass | Should -Be 'graph-403'
        @($r.Reports | ForEach-Object Code) | Should -Be @('si-col-0507', 'si-flow-1211')
    }
    It 'no generic item: an unknown text, a run with its own code, a FailureCode run, a throttled run' {
        @((Send-Fault -Engine 'endpoint' -Text 'something nobody has seen before').Reports | Where-Object { $_ }).Count | Should -Be 0
        @((Send-Fault -Engine 'endpoint' -Text $script:Texts.NotStored).Reports | ForEach-Object Code) | Should -Be @('si-col-0506') -Because 'its own code, no generic beside it'
        @((Send-Fault -Engine 'endpoint' -Text 'The remote server returned an error: (503) Server Unavailable.' -More @{ FailureCode = 'si-col-0505' }).Reports | ForEach-Object Code) | Should -Be @('si-col-0505')
        @((Send-Fault -Engine 'endpoint' -Text 'Response status code does not indicate success: 429 (Too Many Requests).').Reports | Where-Object { $_ }).Count | Should -Be 0 -Because 'throttling is normal, never a failure item'
    }
}

Describe '3.1.83: the mail pre-flight has its own code (si-mail-1105, the customer''s configuration)' {
    It 'both pre-flight texts -> si-mail-1105 and class config-missing; the run record: the code first, ONE item, action customer; anonymous: the item' {
        $mail = 'MAIL PRE-FLIGHT FAILED -- $global:Report_SendMail is true and SI_Mail_Mode is sharedMailbox, but: no shared mailbox is configured (SI_Mail_From) -- run setup\Set-SIMail.ps1 or Settings > E-mail > Set up mail.'
        $smtp = 'SMTP PRE-FLIGHT FAILED -- $global:Report_SendMail is true and $global:Mail_SendAnonymous is $false (authenticated SMTP), but the following credential(s) are empty: SMTPPassword.'
        foreach ($t in $mail, $smtp) {
            Resolve-SIRunFaultCode -Text $t | Should -Be 'si-mail-1105'
            Get-SIErrorClass -Message $t | Should -Be 'config-missing'
        }
        $r = Send-Fault -Engine 'risk-analysis' -Text $mail
        $r.ErrorClass | Should -Be 'config-missing'
        $r.ErrorText | Should -Match '^si-mail-1105: MAIL PRE-FLIGHT FAILED'
        @($r.Reports | ForEach-Object Code) | Should -Be @('si-mail-1105')
        @($r.Reports)[0].CauseClass | Should -Be 'customer-config'
        @($r.Reports)[0].Action | Should -Be 'customer'
        @((Send-Fault -Engine 'risk-analysis' -Text $smtp -Mode 'anonymous').Reports | ForEach-Object Code) | Should -Be @('si-mail-1105')
    }
}

Describe '3.1.83 R1: with the switch OFF (the kill switch; ON by default since #1624) no generic item leaves' {
    BeforeAll { $script:GenericOffSaved = (Get-SIUplinkCausesContract).SendRunGenericCodes; (Get-SIUplinkCausesContract).SendRunGenericCodes = $false }
    AfterAll { (Get-SIUplinkCausesContract).SendRunGenericCodes = $script:GenericOffSaved }
    It 'a refused Graph call, a missing setting, a 503: the class as before, no item' {
        (Get-SIUplinkCausesContract).SendRunGenericCodes | Should -BeFalse
        foreach ($t in 'GET https://graph.microsoft.com/v1.0/users: The remote server returned an error: (403) Forbidden.', "Cannot bind argument to parameter 'WorkspaceId' because it is an empty string.", 'The remote server returned an error: (503) Server Unavailable.') {
            $r = Send-Fault -Engine 'endpoint' -Text $t
            $r.ErrorClass | Should -Not -Be 'unknown'
            @($r.Reports | Where-Object { $_ }).Count | Should -Be 0 -Because "switch off: '$t'"
        }
    }
}
Describe 'the run record of a fault SecurityInsight words itself' {
    It 'DD1CE0D5: Risk Analysis built on a partial profile run -> class upstream-partial, the code first in the text, one item' {
        $r = Send-Fault -Engine 'risk-analysis' -Text $script:Texts.RaUpstream
        $r.Outcome | Should -Be 'warning'
        $r.ErrorClass | Should -Be 'upstream-partial'
        $r.ErrorText | Should -Match '^si-ra-0915: built on incomplete profile data'
        @($r.Reports | Where-Object { $_.Code -eq 'si-ra-0915' }).Count | Should -Be 1
        ($r.Reports | Where-Object { $_.Code -eq 'si-ra-0915' }).Action | Should -Be 'none'
    }
    It '1B60BEDE / A52FD36A: the CMDB sync on a partial snapshot and the endpoint''s columns not stored -> their own class and code' {
        $c = Send-Fault -Engine 'endpoint' -Text $script:Texts.CmdbPartial
        $c.ErrorClass | Should -Be 'upstream-partial'
        $c.ErrorText | Should -Match '^si-cmdb-0703: partial snapshot -- '
        $r = Send-Fault -Engine 'endpoint' -Text $script:Texts.NotStored
        $r.ErrorClass | Should -Be 'column-not-ready'
        $r.ErrorText | Should -Match '^si-col-0506: '
        @($r.Reports | ForEach-Object Code) | Should -Contain 'si-col-0506'
    }
    It 'a run whose items already carry other codes still has ONE stable code: its own, first in the text' {
        # a scoped note of another code on the same run (#1227)
        $global:SI_RunNoteCodes = New-Object System.Collections.Generic.List[object]
        $global:SI_RunNoteCodes.Add([pscustomobject]@{ Code = 'si-col-0505'; Text = 'some sign-ins could not be read'; Step = 'privileged-logons' })
        $script:Posts.Clear(); $global:SI_TelemetryHalted = $null; $global:SI_TelemetryWarned = $null; $global:SI_Telemetry_Enabled = $null
        $rc = [pscustomobject]@{ RunId = 'run-2'; Engine = 'endpoint'; ShardIndex = 0; StartedAt = [datetime]'2026-11-20T06:00:00Z'; FailedStep = 'run' }
        $null = Send-SITelemetryRunEnd -RunContext $rc -ExitReason 'success-partial' -ErrorMessage $script:Texts.NotStored -AssetCount 10 `
            -Context (New-Ctx -Dir $TestDrive) -Transport $script:StubOk -Now ([datetime]'2026-11-20T07:00:00Z') -NoHeartbeat
        $r = @($script:Posts | Where-Object { "$($_.Kind)" -eq 'run' })[0]
        $global:SI_RunNoteCodes = $null
        @($r.Reports | ForEach-Object Code | Sort-Object) | Should -Be @('si-col-0505', 'si-col-0506')
        ([regex]::Match([string]$r.ErrorText, '\bsi-[a-z]+-[0-9]{4}\b')).Value | Should -Be 'si-col-0506' -Because 'Invardia takes the first code in the text'
    }
    It 'D38A715D / 83EC46B2 / B6142C3C: the settings database, an expired token, Log Analytics'' own failure' {
        (Send-Fault -Engine 'endpoint' -Text $script:Texts.Settings).ErrorText | Should -Match '^si-set-0401: '
        $t = Send-Fault -Engine 'endpoint' -Text $script:Texts.TokenExp
        $t.ErrorClass | Should -Be 'sql-login'; $t.ErrorText | Should -Match '^si-data-1406: '
        $l = Send-Fault -Engine 'endpoint' -Text $script:Texts.LaServer
        $l.ErrorClass | Should -Be 'platform-5xx'; @($l.Reports | ForEach-Object Code) | Should -Contain 'si-la-1701'
    }
    It '3.1.83: a run whose code is already known (FailureCode) keeps it first; a fault the rules know is a SECOND item, never put in front of the text' {
        $r = Send-Fault -Engine 'endpoint' -Text $script:Texts.NotStored -More @{ FailureCode = 'si-col-0505' }
        @($r.Reports | ForEach-Object Code) | Should -Be @('si-col-0505', 'si-col-0506')
        $r.ErrorText | Should -Not -Match '^si-col-0506' -Because 'the known code stays the run''s one stable code'
        # the same code twice is ONE item
        $s = Send-Fault -Engine 'endpoint' -Text $script:Texts.NotStored -More @{ FailureCode = 'si-col-0506' }
        @($s.Reports | ForEach-Object Code) | Should -Be @('si-col-0506')
    }
    It 'a text no rule knows is sent as before: no code put in front, no item' {
        $r = Send-Fault -Engine 'endpoint' -Text 'something nobody has seen before'
        $r.ErrorText | Should -Be 'something nobody has seen before'
        @($r.Reports | Where-Object { $_ }).Count | Should -Be 0
    }
    It 'anonymous (Community): the item goes, no text ever' {
        $r = Send-Fault -Engine 'endpoint' -Text $script:Texts.NotStored -Mode 'anonymous'
        $r.PSObject.Properties['ErrorText'] | Should -BeNullOrEmpty
        $r.ErrorClass | Should -Be 'column-not-ready'
    }
}
