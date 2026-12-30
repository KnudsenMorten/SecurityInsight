# TEST-NEEDS: database
#Requires -Version 7.0
<#
    DATA-SI3-B004 / 030 / B011 -- THE SETTINGS MOVE (container\updater\_shared\SI-UpdaterDataMove.ps1; framework DATA-IN-SQL-1 point 3):
    the pre-roll step 1d of setup\Invoke-SIContainerUpdate.ps1 (snapshot, edition, import, ring, consent, compare, hold, pointer),
    the strip 4c after the roll, the post-roll follow-ups, and the operator's own settings files (setup\_shared\SI-LocalSettingsMove.ps1).
    Fixture jobs: tests\fixtures\data-move\pro-jobs.json / community-jobs.json (ARM shape). Azure is an in-memory fake (the jobs,
    PATCH applied as ARM would); the database is the test SQL Server (TEST_SQL_*) with this release's schema.
      T1  the right scope (one solution row / an engine's row / nothing for a group that never carried it)
      T2  an existing row is never changed
      T3  the env ring is recorded (source move)
      T4  zero differences: the pointer goes on every engine job, nothing else changes, the update goes on
      T5  one difference holds: si-upd-0828, no PATCH, no value in the report; the rerun after a fix goes on
      T6  the edition evidence order and its conflict alert (pure + recorded)
      T7  the edition alert is sent once
      T8  secrets are never copied
      T9  the strip never takes off a name this release still reads
      T10 the strip after the roll: only jobs on this release, everything else kept
      T11 a second run writes nothing
      T12 failure modes hold with si-upd-0829
      T13 the classes (db-owned, pointer, refused-today, retired, unknown without a reader)
      L1-L3 the operator's own settings files
      W   wiring (where the steps sit in the update script, the post-roll run, the script hook)
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = [bool]($env:SI_TEST_LOCALSQL)
}

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-Settings.ps1')
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-V1Parity.ps1')
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-ProSettings.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InstallRing.ps1')
    . (Join-Path $script:SIRoot 'container\_shared\SI-ContainerConfig.ps1')
    # the roll's own job fingerprint (what a PATCH may change) and the version mark's name
    . (Join-Path $script:SIRoot 'setup\_shared\SI-UpdateRest.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-FastRoll.ps1')
    # review 3.1.112 B2: the install's wiring -- its record and the close-loop's connector row (loaded by the update's step 1d too)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InstallNames.ps1')
    # the close-loop's connector (a Pro part: named only through the ONE seam, PUB-6)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-ProParts.ps1')
    . (Join-SIProPartPath -Root $script:SIRoot -Name 'cmdb.connector')
    . (Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1')
    . (Join-Path $script:SIRoot 'setup\_shared\SI-LocalSettingsMove.ps1')
    # what THIS release's code still reads, from a SCAN of the real tree (review 3.1.112 L2: never a hand list)
    $script:TreeReads = Get-SIDataMoveTreeReads -Root $script:SIRoot
    $script:Catalog = @(Get-SISettingsCatalog -SIRoot $script:SIRoot)
    $script:Retired = @(Get-SISettingsRetiredNames -SIRoot $script:SIRoot)
    function script:Get-Fixture([string]$Name) { @((Get-Content -Raw (Join-Path $script:SIRoot "tests\fixtures\data-move\$Name.json") | ConvertFrom-Json).value) }
    # nobody reads anything (the move's own view of a release whose readers are all in the database) unless a test says so
    function script:New-Reads([string[]]$Globals = @(), [string[]]$Env = @(), [int]$CfgImport = 0, [string[]]$Cfg = @()) {
        $r = [pscustomobject]@{ Globals = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                                Cfg = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                                Env = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); CfgImport = $CfgImport; Files = 1 }
        foreach ($x in $Globals) { [void]$r.Globals.Add($x) }; foreach ($x in $Env) { [void]$r.Env.Add($x) }; foreach ($x in $Cfg) { [void]$r.Cfg.Add($x) }
        $r
    }
    # Azure in memory: the jobs; a PATCH replaces the template (as ARM does), a refusal or a throw on demand
    function script:New-FakeArm([object[]]$Jobs, [int]$PatchStatus = 200, [switch]$ListThrows) {
        $s = [pscustomobject]@{ Jobs = [ordered]@{}; Patches = (New-Object System.Collections.Generic.List[object]) }
        foreach ($j in $Jobs) { $s.Jobs[[string]$j.name] = ($j | ConvertTo-Json -Depth 30 | ConvertFrom-Json) }
        $list = if ($ListThrows) { { throw 'HTTP 503: the service is busy' } } else { { @($s.Jobs.Values | ForEach-Object { $_ | ConvertTo-Json -Depth 30 | ConvertFrom-Json }) }.GetNewClosure() }
        $patch = { param($Name, $Body)
            $s.Patches.Add([pscustomobject]@{ Name = $Name; Body = $Body })
            if ($PatchStatus -ge 300) { return [pscustomobject]@{ Status = $PatchStatus; Body = 'refused' } }
            $b = $Body | ConvertFrom-Json
            $s.Jobs[$Name].properties.template = $b.properties.template
            [pscustomobject]@{ Status = 200; Body = '' } }.GetNewClosure()
        $s | Add-Member -NotePropertyName Seams -NotePropertyValue @{ ListJobs = $list; PatchJob = $patch; Sleep = { param($x) }; Log = { param($m) }; RgTag = { '' } }
        $s
    }
    $script:Default = [pscustomobject]@{ Server = 'server'; Database = 'sqldb-si'; KeyVault = 'kv-si-example' }
    $script:EngineOf = { param($jobs) @($jobs | Where-Object { @($_.properties.template.containers | Where-Object { [string]$_.image -like '*/si-orchestrator*' }).Count } | ForEach-Object { [string]$_.name }) }
    function script:Get-EnvNames($Job) { @($Job.properties.template.containers[0].env | ForEach-Object { [string]$_.name }) }
    # (fix 3.1.113) one env value on a fixture job: set (added when missing) / taken off
    function script:Set-JobEnv($Job, [string]$Name, [string]$Value) {
        $c = $Job.properties.template.containers[0]
        $e = @($c.env | Where-Object { [string]$_.name -eq $Name })
        if ($e.Count) { $e[0].value = $Value } else { $c.env = @($c.env) + @([pscustomobject]@{ name = $Name; value = $Value }) }
    }
    function script:Remove-JobEnv($Job, [string[]]$Names) { $c = $Job.properties.template.containers[0]; $c.env = @($c.env | Where-Object { $Names -notcontains [string]$_.name }) }
    # (fix 3.1.113) the internal install as read live on 2026-12-23 (read only, values of the Risk Analysis switches only): both
    # Risk Analysis producers SI_RA_SEND_TO_LOG_ANALYTICS=1 / SI_RA_BUILD_SUMMARY_BY_AI=0 (SI_CFG_ true / false), and the Detailed
    # scale-out worker made from its producer (Get-SIRaWorkerEnvArgs) that still says SI_RA_BUILD_SUMMARY_BY_AI=1 (SI_CFG_ TRUE)
    function script:Get-InternalWithWorker {
        $jobs = @(Get-Fixture 'internal-3111-jobs')
        $det = @($jobs | Where-Object { $_.name -eq 'caj-si-risk-analysis-detailed' })[0]
        $wk = $det | ConvertTo-Json -Depth 30 | ConvertFrom-Json
        $wk.name = 'caj-si-raworker-detailed'; $wk.properties.template.containers[0].name = 'caj-si-raworker-detailed'
        Remove-JobEnv $wk @('SI_RA_SCALE_OUT', 'SI_RA_WORKER_JOB', 'SI_RA_WORKERS', 'SI_ROLE', 'SI_RA_SCALEOUT_ROLE')
        Set-JobEnv $wk 'SI_ROLE' 'ra'; Set-JobEnv $wk 'SI_RA_SCALEOUT_ROLE' 'worker'; Set-JobEnv $wk 'SI_RA_WORKERS' '4'
        foreach ($j in @($jobs | Where-Object { $_.name -in 'caj-si-risk-analysis', 'caj-si-risk-analysis-detailed' })) {
            Set-JobEnv $j 'SI_RA_SEND_TO_LOG_ANALYTICS' '1'; Set-JobEnv $j 'SI_RA_BUILD_SUMMARY_BY_AI' '0'
            Set-JobEnv $j 'SI_CFG_SendToLogAnalytics' 'true'; Set-JobEnv $j 'SI_CFG_BuildSummaryByAI' 'false'
        }
        Set-JobEnv $wk 'SI_RA_SEND_TO_LOG_ANALYTICS' '1'; Set-JobEnv $wk 'SI_RA_BUILD_SUMMARY_BY_AI' '1'
        Set-JobEnv $wk 'SI_CFG_SendToLogAnalytics' 'true'; Set-JobEnv $wk 'SI_CFG_BuildSummaryByAI' 'TRUE'
        @($jobs) + @($wk)
    }
    # the plan, the rows as they would be after the import, and the compare (pure)
    function script:Invoke-PlanCompare([object[]]$Jobs, [object[]]$Rows = @(), $Reads) {
        if (-not $Reads) { $Reads = $script:TreeReads }
        $p = New-SIDataMovePlan -Jobs $Jobs -Rows $Rows -Catalog $script:Catalog -Retired $script:Retired -Reads $Reads
        $after = @(@($Rows) + @(foreach ($i in $p.Imports) { [pscustomobject]@{ Name = $i.Name; Scope = $i.Scope; ValueJson = (ConvertTo-SIDataMoveCanonicalJson $i.Value); KeyVaultSecretName = $null } }) | Where-Object { $_ })
        [pscustomobject]@{ Plan = $p; Cmp = @(Get-SIDataMoveCompare -Plan $p -RowsAfter $after -Catalog $script:Catalog) }
    }
    function script:Format-Diffs($Cmp) { (@($Cmp | Where-Object { -not $_.Same } | ForEach-Object { '{0} ({1}): {2}' -f $_.Name, $_.Scope, $_.Why }) -join "`n") }
    # the row every Pro install got from the 3.1.111 update's step 9e (#830, setup\_shared\SI-ReportCopyDefault.ps1)
    $script:Row830 = [pscustomobject]@{ Name = 'SendToLogAnalytics'; Scope = 'solution'; ValueJson = 'false'; KeyVaultSecretName = $null }
}

Describe 'T1 / T13 the plan: scope per setting, and the classes that are never imported (pure)' {
    It 'Pro: a value every engine group carries = ONE solution row; one engine''s own value = its engine row; nothing for the rest' {
        $p = New-SIDataMovePlan -Jobs (Get-Fixture 'pro-jobs') -Rows @() -Catalog $script:Catalog -Retired $script:Retired -Reads (New-Reads)
        $im = @{}; foreach ($i in $p.Imports) { $im["$($i.Name)|$($i.Scope)"] = $i }
        foreach ($n in 'AI_MaxAttempts', 'CsaAttributeSet', 'DedupeKeyCandidates', 'SI_AISummary_Mode', 'SI_CVE_MinCvssScore') { $im.ContainsKey("$n|solution") | Should -BeTrue -Because "$n is on every engine job with one value" }
        $im['AI_MaxAttempts|solution'].Value | Should -Be 3
        @($im['DedupeKeyCandidates|solution'].Value) | Should -Be @('DeviceId', 'Name')
        $im['SI_CVE_MinCvssScore|solution'].Value | Should -Be 7.5
        $im.ContainsKey('AutoBucketMax|engine:risk-analysis') | Should -BeTrue -Because 'only the Risk Analysis job carries it'
        $im.ContainsKey('AutoBucketMax|solution') | Should -BeFalse
        $im['SI_AssetLimit_Endpoint|engine:endpoint'].Value | Should -Be 500 -Because 'SI_ASSET_LIMIT on the endpoint producer and worker'
        $im['SendMail|engine:risk-analysis'].Value | Should -BeTrue -Because 'SI_RA_SEND_MAIL applied to the Risk Analysis job only'
        $im.ContainsKey('SendMail|solution') | Should -BeFalse
        $im['SI_Updater_ImagePrune|solution'].Value | Should -BeFalse
        $im['SI_Updater_WaitMinutes|solution'].Value | Should -Be 45
        $p.Ring.Ring | Should -Be 2
        @($p.Unresolved).Count | Should -Be 0
    }
    It 'T13: the pointer, the refused-today names, a retired name, a shipped start time and a name nobody reads are never imported and never a difference' {
        $p = New-SIDataMovePlan -Jobs (Get-Fixture 'pro-jobs') -Rows @() -Catalog $script:Catalog -Retired $script:Retired -Reads (New-Reads)
        $names = @($p.Imports | ForEach-Object { $_.Name })
        foreach ($n in 'SI_ProSqlServer', 'SI_ProSqlDatabase', 'SI_KeyVaultName', 'SI_StorageAccount', 'SI_EnableAI_endpoint', 'SI_PrestageInfra', 'SI_Pipeline_StartTime', 'SI_Operator_Note') { $names | Should -Not -Contain $n }
        $cmp = Get-SIDataMoveCompare -Plan $p -RowsAfter @(foreach ($i in $p.Imports) { [pscustomobject]@{ Name = $i.Name; Scope = $i.Scope; ValueJson = (ConvertTo-SIDataMoveCanonicalJson $i.Value); KeyVaultSecretName = $null } }) -Catalog $script:Catalog
        @($cmp | Where-Object { -not $_.Same }).Count | Should -Be 0
    }
    It 'T13: a customer start time that lived only on the jobs is kept (the #986 rule); with a row or a stored pipeline start it is not' {
        $jobs = Get-Fixture 'pro-jobs'
        foreach ($j in $jobs) { foreach ($e in @($j.properties.template.containers[0].env)) { if ($e.name -eq 'SI_CFG_SI_Pipeline_StartTime') { $e.value = '06:15' } } }
        @((New-SIDataMovePlan -Jobs $jobs -Rows @() -Catalog $script:Catalog -Reads (New-Reads)).Imports | Where-Object { $_.Name -eq 'SI_Pipeline_StartTime' }).Count | Should -Be 1
        @((New-SIDataMovePlan -Jobs $jobs -Rows @() -Catalog $script:Catalog -Reads (New-Reads) -FlowStart $true).Imports | Where-Object { $_.Name -eq 'SI_Pipeline_StartTime' }).Count | Should -Be 0
        @((New-SIDataMovePlan -Jobs $jobs -Rows @([pscustomobject]@{ Name = 'SI_Pipeline_StartTime'; Scope = 'solution'; ValueJson = '"19:00"' }) -Catalog $script:Catalog -Reads (New-Reads)).Imports | Where-Object { $_.Name -eq 'SI_Pipeline_StartTime' }).Count | Should -Be 0
    }
    It 'a name not in the catalog that this release STILL reads is a difference (it cannot be stored)' {
        $p = New-SIDataMovePlan -Jobs (Get-Fixture 'pro-jobs') -Rows @() -Catalog $script:Catalog -Reads (New-Reads -Globals 'SI_Operator_Note')
        @($p.Unresolved | Where-Object { $_.Name -eq 'SI_Operator_Note' }).Count | Should -BeGreaterThan 0
    }
    It 'two jobs of one engine with different values cannot be one engine row: unresolved' {
        $jobs = Get-Fixture 'pro-jobs'
        foreach ($e in @(($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-worker' }).properties.template.containers[0].env)) { if ($e.name -eq 'SI_ASSET_LIMIT') { $e.value = '900' } }
        $p = New-SIDataMovePlan -Jobs $jobs -Rows @() -Catalog $script:Catalog -Reads (New-Reads)
        @($p.Unresolved | Where-Object { $_.Name -eq 'SI_AssetLimit_Endpoint' -and $_.Group -eq 'endpoint' }).Count | Should -Be 1
    }
    It '3.1.121: "null" on every job is "not set": nothing is stored for it and nothing holds (<Name>)' -ForEach @(
        @{ Name = 'Mail_SendAnonymous'; Text = 'null' }, @{ Name = 'Mail_SendAnonymous'; Text = '' }, @{ Name = 'RA_MailEvenIfEmpty'; Text = 'null' }
        @{ Name = 'AutoBucketMaxRampDoublings'; Text = 'null' }, @{ Name = 'AutoBucketMaxRampDoublings'; Text = '' }, @{ Name = 'SI_CiWorkbook'; Text = 'null' }) {
        $jobs = Get-Fixture 'pro-jobs'; foreach ($j in (& $script:EngineOf $jobs)) { Set-JobEnv @($jobs | Where-Object { $_.name -eq $j })[0] ("SI_CFG_$Name") $Text }
        $r = Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)
        @($r.Plan.Imports | Where-Object { $_.Name -eq $Name }).Count | Should -Be 0 -Because 'a stored "no" is another answer than "not set"'
        @($r.Plan.Unresolved | Where-Object { $_.Name -eq $Name }).Count | Should -Be 0
        @($r.Cmp | Where-Object { $_.Name -eq $Name -and -not $_.Same }).Count | Should -Be 0
        # a real value is still moved
        foreach ($j in (& $script:EngineOf $jobs)) { Set-JobEnv @($jobs | Where-Object { $_.name -eq $j })[0] 'SI_CFG_Mail_SendAnonymous' 'false' }
        @((Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)).Plan.Imports | Where-Object { $_.Name -eq 'Mail_SendAnonymous' }).Count | Should -BeGreaterThan 0
    }
    It '3.1.121: a yes / no whose shipped default is yes keeps what the jobs say; a setting not in the catalog is never "not set"' {
        Test-SIDataMoveUnset -Text 'null' -Setting ([pscustomobject]@{ type = 'bool'; default = $true }) | Should -BeFalse
        Test-SIDataMoveUnset -Text 'null' -Setting ([pscustomobject]@{ type = 'int'; default = 5 }) | Should -BeFalse
        Test-SIDataMoveUnset -Text 'null' -Setting $null | Should -BeFalse
        Test-SIDataMoveUnset -Text '0' -Setting ([pscustomobject]@{ type = 'int' }) | Should -BeFalse
        Test-SIDataMoveUnset -Text '' -Setting ([pscustomobject]@{ type = 'text' }) | Should -BeFalse
    }
    It '3.1.121: "not set" beside an explicit "no" holds only where the two send mail differently: <What>' -ForEach @(
        @{ What = 'a sign-in user on every job: agrees'; Both = @{ SmtpServer = 'relay.example.invalid'; SMTPUser = 'si@example.com' }; Hold = 0 }
        @{ What = 'the same with SI_Mail_Mode smtp and the password on the jobs: agrees'; Both = @{ SI_Mail_Mode = 'smtp'; SmtpServer = 'relay.example.invalid'; SMTPUser = 'si@example.com' }; Secret = $true; Hold = 0 }
        @{ What = 'a sign-in user on the job that says no only: holds'; Both = @{ SmtpServer = 'relay.example.invalid' }; Prod = @{ SMTPUser = 'si@example.com' }; Hold = 1 }
        @{ What = 'a sign-in user on the job without the answer only: holds'; Both = @{ SmtpServer = 'relay.example.invalid' }; Work = @{ SMTPUser = 'si@example.com' }; Hold = 1 }
        @{ What = 'the shared mailbox: agrees'; Both = @{ SI_Mail_Mode = 'sharedMailbox'; SI_Mail_From = 'si@example.com'; SmtpServer = 'relay.example.invalid' }; Hold = 0 }
        @{ What = 'no mail set up: agrees'; Both = @{}; Hold = 0 }
        @{ What = 'a relay and no sign-in user at all: holds'; Both = @{ SI_Mail_Mode = 'smtp'; SmtpServer = 'relay.example.invalid' }; Hold = 1 }
        @{ What = 'the sign-in user is stored: agrees'; Both = @{ SmtpServer = 'relay.example.invalid' }; Row = @('SMTPUser', '"si@example.com"'); Hold = 0 }
        @{ What = 'the shared mailbox is stored, the jobs still say a relay: agrees'; Both = @{ SmtpServer = 'relay.example.invalid' }; Row = @('SI_Mail_Mode', '"sharedMailbox"'); Hold = 0 }) {
        $jobs = Get-Fixture 'pro-jobs'; $prodJob = @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-producer' })[0]; $workJob = @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-worker' })[0]
        foreach ($j in $prodJob, $workJob) {
            Remove-JobEnv $j @('SI_CFG_Mail_SendAnonymous'); foreach ($k in $Both.Keys) { Set-JobEnv $j "SI_CFG_$k" $Both[$k] }
            if ($Secret) { $c = $j.properties.template.containers[0]; $c.env = @($c.env) + @([pscustomobject]@{ name = 'SMTP_PASSWORD'; secretRef = 'smtp-password' }) }
        }
        if ($Prod) { foreach ($k in $Prod.Keys) { Set-JobEnv $prodJob "SI_CFG_$k" $Prod[$k] } }
        if ($Work) { foreach ($k in $Work.Keys) { Set-JobEnv $workJob "SI_CFG_$k" $Work[$k] } }
        Set-JobEnv $prodJob 'SI_CFG_Mail_SendAnonymous' 'false'
        $rows = @(if ($Row) { [pscustomobject]@{ Name = $Row[0]; Scope = 'solution'; ValueJson = $Row[1]; KeyVaultSecretName = $null } })
        $r = Invoke-PlanCompare -Jobs $jobs -Rows $rows -Reads (New-Reads)
        @($r.Plan.Unresolved | Where-Object { $_.Name -eq 'Mail_SendAnonymous' -and $_.Group -eq 'endpoint' }).Count | Should -Be $Hold
        if (-not $Hold) { @($r.Plan.Imports | Where-Object { $_.Name -eq 'Mail_SendAnonymous' -and $_.Value -eq $false }).Count | Should -Be 1 -Because 'the explicit answer is kept' }
        # the rule is the mail transport's own, asked, not written a second time
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1'))
        [regex]::Matches($src, 'Get-SIMailSettings -Globals').Count | Should -Be 2
    }
    It '3.1.121: two jobs of one engine that say the same in another spelling agree (<What>); a real difference still holds' -ForEach @(
        @{ What = 'a list in another order'; Name = 'SI_GuardMail_To'; One = '["a@example.com","b@example.com"]'; Two = '["b@example.com","a@example.com"]'; Other = '["b@example.com"]'; Kept = '["a@example.com","b@example.com"]' }
        @{ What = 'blanks after a text'; Name = 'CsaAttributeSet'; One = 'Security  '; Two = 'Security'; Other = 'Safety'; Kept = '"Security"' }) {
        $jobs = Get-Fixture 'pro-jobs'
        Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-producer' })[0] ("SI_CFG_$Name") $One
        Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-worker' })[0] ("SI_CFG_$Name") $Two
        $r = Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)
        @($r.Plan.Unresolved | Where-Object { $_.Name -eq $Name }).Count | Should -Be 0
        @($r.Cmp | Where-Object { $_.Name -eq $Name -and -not $_.Same }).Count | Should -Be 0
        $im = @($r.Plan.Imports | Where-Object { $_.Name -eq $Name -and ($_.Scope -eq 'solution' -or $_.Scope -eq 'engine:endpoint') }); $im.Count | Should -Be 1
        ConvertTo-SIDataMoveCanonicalJson $im[0].Value | Should -Be $Kept
        Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-worker' })[0] ("SI_CFG_$Name") $Other
        @((Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq $Name -and $_.Group -eq 'endpoint' }).Count | Should -Be 1
    }
    It '3.1.121: a list whose order decides something holds when two jobs have another order; every such name is a list of the catalog' {
        $jobs = Get-Fixture 'pro-jobs'; Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-worker' })[0] 'SI_CFG_DedupeKeyCandidates' '["Name","DeviceId"]'
        @((Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq 'DedupeKeyCandidates' -and $_.Group -eq 'endpoint' }).Count | Should -Be 1
        @(Get-SIDataMoveOrderedLists).Count | Should -Be 6
        foreach ($n in @(Get-SIDataMoveOrderedLists)) { @($script:Catalog | Where-Object { $_.name -eq $n -and $_.type -eq 'list' }).Count | Should -Be 1 -Because $n }
    }
    It '3.1.121: "not set" beside an explicit "no" in one engine is a difference for the mail sign-in (<What>); the same answer on both agrees' -ForEach @(
        @{ What = 'the word null'; Text = 'null' }, @{ What = 'an empty text'; Text = '' }, @{ What = 'no such name'; Text = $null }) {
        $jobs = Get-Fixture 'pro-jobs'; $prod = @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-producer' })[0]; $work = @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-worker' })[0]
        foreach ($j in $prod, $work) { Set-JobEnv $j 'SI_CFG_SmtpServer' 'relay.example.invalid' }   # mail goes through a relay, no sign-in user
        Set-JobEnv $prod 'SI_CFG_Mail_SendAnonymous' 'false'
        if ($null -eq $Text) { Remove-JobEnv $work @('SI_CFG_Mail_SendAnonymous') } else { Set-JobEnv $work 'SI_CFG_Mail_SendAnonymous' $Text }
        @((Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq 'Mail_SendAnonymous' -and $_.Group -eq 'endpoint' }).Count | Should -Be 1
        # a stored answer is what both jobs ran with
        $row = [pscustomobject]@{ Name = 'Mail_SendAnonymous'; Scope = 'solution'; ValueJson = 'false'; KeyVaultSecretName = $null }
        @((Invoke-PlanCompare -Jobs $jobs -Rows @($row) -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq 'Mail_SendAnonymous' }).Count | Should -Be 0
        Set-JobEnv $work 'SI_CFG_Mail_SendAnonymous' 'no'
        @((Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq 'Mail_SendAnonymous' -and $_.Group -eq 'endpoint' }).Count | Should -Be 0
        # every other yes / no with the shipped "no": a job without it still agrees with an explicit "no"
        Set-JobEnv $prod 'SI_CFG_RA_MailEvenIfEmpty' 'false'; Remove-JobEnv $work @('SI_CFG_RA_MailEvenIfEmpty')
        @((Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq 'RA_MailEvenIfEmpty' -and $_.Group -eq 'endpoint' }).Count | Should -Be 0
    }
    It '3.1.121: a blank or ignored job value is no value: beside a job with one it is a difference (<Env> = "<Text>"), on every job it is nothing' -ForEach @(
        @{ Env = 'SI_ASSET_LIMIT'; Key = 'SI_AssetLimit_Endpoint'; Text = '' }, @{ Env = 'SI_ASSET_LIMIT'; Key = 'SI_AssetLimit_Endpoint'; Text = 'many' }, @{ Env = 'SI_SINKS'; Key = 'SI_Sinks_Endpoint'; Text = ' ' }) {
        $jobs = Get-Fixture 'pro-jobs'; $prod = @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-producer' })[0]; $work = @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-worker' })[0]
        $good = if ($Env -eq 'SI_SINKS') { 'LA' } else { '500' }
        Set-JobEnv $prod $Env $good; Set-JobEnv $work $Env $Text
        @((Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq $Key -and $_.Group -eq 'endpoint' }).Count | Should -Be 1
        # the blank job ran with the stored row: the same value agrees
        $json = if ($Env -eq 'SI_SINKS') { '["LA"]' } else { '500' }
        $row = [pscustomobject]@{ Name = $Key; Scope = 'solution'; ValueJson = $json; KeyVaultSecretName = $null }
        @((Invoke-PlanCompare -Jobs $jobs -Rows @($row) -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq $Key }).Count | Should -Be 0
        Set-JobEnv $prod $Env $Text
        $r = Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)
        @($r.Plan.Unresolved | Where-Object { $_.Name -eq $Key }).Count | Should -Be 0
        @($r.Plan.Imports | Where-Object { $_.Name -eq $Key }).Count | Should -Be 0
    }
    It '3.1.121: a job value on only some jobs of an engine agrees when it is the shipped default; another value still holds' {
        $jobs = Get-Fixture 'pro-jobs'; $prod = @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-producer' })[0]
        Set-JobEnv $prod 'SI_SINKS' 'LA,JSON,Excel'
        @((Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq 'SI_Sinks_Endpoint' }).Count | Should -Be 0
        Set-JobEnv $prod 'SI_SINKS' 'LA'
        @((Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)).Plan.Unresolved | Where-Object { $_.Name -eq 'SI_Sinks_Endpoint' }).Count | Should -Be 1
    }
    It '3.1.121: the ledger database and the sign-in app in other capitals on two jobs are one value; another name is two' {
        $jobs = Get-Fixture 'pro-jobs'; $n = @((Get-SIDataMoveWiringMap).Keys)[0]; $n | Should -Not -BeNullOrEmpty
        $a = @($jobs | Where-Object { $_.name -eq 'caj-si-flow' })[0]; $b = @($jobs | Where-Object { $_.name -eq 'caj-si-identity' })[0]
        Set-JobEnv $a "SI_CFG_$n" 'Sql-Ledger'; Set-JobEnv $b "SI_CFG_$n" 'sql-ledger'
        @((Get-SIDataMoveWiringValues -Jobs $jobs).Record[$n]).Count | Should -Be 1
        Set-JobEnv $b "SI_CFG_$n" 'sql-other'
        @((Get-SIDataMoveWiringValues -Jobs $jobs).Record[$n]).Count | Should -Be 2
    }
    It '3.1.121: a ServiceNow job an update made without the consent is "not set": the answer the other jobs carry is kept, nothing holds (<What>); a job that says another answer still holds' -ForEach @(
        @{ What = 'the only job of its engine'; Pair = $false }, @{ What = 'beside another job of its engine'; Pair = $true }) {
        $jobs = @(Get-Fixture 'community-jobs'); $src = @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint' })[0]
        $new = { param($Name) $c = $src | ConvertTo-Json -Depth 30 | ConvertFrom-Json; $c.name = $Name; $c.properties.template.containers[0].name = $Name; Set-JobEnv $c 'SI_ENGINE' 'asset-vulnerabilities'; $c }
        $snow = & $new 'caj-si-asset-vulns-servicenow'; Remove-JobEnv $snow @('SI_CFG_SI_Invardia_Connect', 'SI_INVARDIA_CONNECT')
        $all = @($jobs) + @($snow); if ($Pair) { $all += @(& $new 'caj-si-asset-vulns') }
        $r = Invoke-PlanCompare -Jobs $all -Reads (New-Reads)
        @($r.Plan.Unresolved | Where-Object { $_.Name -eq 'SI_Invardia_Connect' }).Count | Should -Be 0
        $im = @($r.Plan.Imports | Where-Object { $_.Name -eq 'SI_Invardia_Connect' }); $im.Count | Should -Be 1; $im[0].Scope | Should -Be 'solution'; $im[0].Value | Should -BeTrue
        @($r.Cmp | Where-Object { $_.Name -eq 'SI_Invardia_Connect' -and -not $_.Same }).Count | Should -Be 0
        # it says no while the others say yes: two answers, held
        Set-JobEnv $snow 'SI_CFG_SI_Invardia_Connect' 'false'
        $r2 = Invoke-PlanCompare -Jobs $all -Reads (New-Reads)
        @($r2.Plan.Imports | Where-Object { $_.Name -eq 'SI_Invardia_Connect' }).Count | Should -Be 0
        (@($r2.Plan.Unresolved | Where-Object { $_.Name -eq 'SI_Invardia_Connect' }).Count + @($r2.Cmp | Where-Object { $_.Name -eq 'SI_Invardia_Connect' -and -not $_.Same }).Count) | Should -BeGreaterThan 0
        # nobody carries it: nothing is stored (a Community install stays not connected)
        foreach ($j in $all) { Remove-JobEnv $j @('SI_CFG_SI_Invardia_Connect', 'SI_INVARDIA_CONNECT') }
        @((Invoke-PlanCompare -Jobs $all -Reads (New-Reads)).Plan.Imports | Where-Object { $_.Name -eq 'SI_Invardia_Connect' }).Count | Should -Be 0
    }
    It 'Community: the consent goes to ONE install-wide row; jobs that disagree hold (Q4)' {
        $p = New-SIDataMovePlan -Jobs (Get-Fixture 'community-jobs') -Rows @() -Catalog $script:Catalog -Reads (New-Reads)
        @($p.Imports | Where-Object { $_.Name -eq 'SI_Invardia_Connect' -and $_.Scope -eq 'solution' }).Count | Should -Be 1
        # (review 3.1.112 B1: no 3.1.111 setup put a consent on the updater -- the fixture's updater carries none; two ENGINE jobs disagree)
        $jobs = Get-Fixture 'community-jobs'
        @(Get-EnvNames ($jobs | Where-Object { $_.name -eq 'caj-si-updater' })) | Should -Not -Contain 'SI_INVARDIA_CONNECT'
        foreach ($e in @(($jobs | Where-Object { $_.name -eq 'caj-si-endpoint' }).properties.template.containers[0].env)) { if ($e.name -eq 'SI_CFG_SI_Invardia_Connect') { $e.value = 'false' } }
        $p2 = New-SIDataMovePlan -Jobs $jobs -Rows @() -Catalog $script:Catalog -Reads (New-Reads)
        @($p2.Imports | Where-Object { $_.Name -eq 'SI_Invardia_Connect' }).Count | Should -Be 0
        $cmp = Get-SIDataMoveCompare -Plan $p2 -RowsAfter @() -Catalog $script:Catalog
        @($cmp | Where-Object { $_.Name -eq 'SI_Invardia_Connect' -and -not $_.Same }).Count | Should -BeGreaterThan 0
    }
    It 'B011: the updater''s source -> SI_Updater_Source: a feed job imports ''feed'' and its URL (a SAS link) is never in the snapshot, the plan or the result; community / invardia as set; nothing set = nothing' {
        # (the key comes with branch D's catalog; here it is added to the catalog this case reads)
        $cat = @($script:Catalog | Where-Object { $_.name -ne 'SI_Updater_Source' }) + @([pscustomobject]@{ name = 'SI_Updater_Source'; type = 'enum'; values = @('invardia', 'community', 'feed'); default = $null; secret = $false; engines = @() })
        $sas = 'https://stsifeed.blob.core.windows.net/releases/si.zip?sv=2024-11-04&sp=r&sig=SECRETSIGNATUREabc123%3D'
        $jobs = Get-Fixture 'pro-jobs'
        $u = $jobs | Where-Object { $_.name -eq 'caj-si-updater' }
        $u.properties.template.containers[0].env = @($u.properties.template.containers[0].env) + @([pscustomobject]@{ name = 'SI_UPDATER_SOURCE_URL'; value = $sas })
        $p = New-SIDataMovePlan -Jobs $jobs -Rows @() -Catalog $cat -Reads (New-Reads)
        $im = @($p.Imports | Where-Object { $_.Name -eq 'SI_Updater_Source' })
        $im.Count | Should -Be 1; $im[0].Scope | Should -Be 'solution'; $im[0].Value | Should -Be 'feed'
        $cmp = Get-SIDataMoveCompare -Plan $p -RowsAfter @(foreach ($i in $p.Imports) { [pscustomobject]@{ Name = $i.Name; Scope = $i.Scope; ValueJson = (ConvertTo-SIDataMoveCanonicalJson $i.Value); KeyVaultSecretName = $null } }) -Catalog $cat
        @($cmp | Where-Object { $_.Name -eq 'SI_Updater_Source' })[0].Same | Should -BeTrue
        foreach ($text in @((ConvertTo-SIDataMoveSnapshotJson -Job $u), ($p | ConvertTo-Json -Depth 12), ($cmp | ConvertTo-Json -Depth 8))) { $text | Should -Not -Match 'SECRETSIGNATURE' }
        @((ConvertTo-SIDataMoveSnapshotJson -Job $u) | ConvertFrom-Json | Where-Object { $_.name -eq 'SI_UPDATER_SOURCE_URL' })[0].redacted | Should -BeTrue
        $c = New-SIDataMovePlan -Jobs (Get-Fixture 'community-jobs') -Rows @() -Catalog $cat -Reads (New-Reads)
        @($c.Imports | Where-Object { $_.Name -eq 'SI_Updater_Source' })[0].Value | Should -Be 'community'
        $none = New-SIDataMovePlan -Jobs (Get-Fixture 'pro-jobs') -Rows @() -Catalog $cat -Reads (New-Reads)
        @($none.Imports | Where-Object { $_.Name -eq 'SI_Updater_Source' }).Count | Should -Be 0 -Because 'the Pro fixture''s updater names no source'
    }
    It 'the frozen 3.1.110 decode: the job saw [int64] for 3, a list for [LA,Excel], a string for a plain word' {
        ConvertFrom-SIDataMoveEnvValue '3' | Should -BeOfType [long]
        ((ConvertFrom-SIDataMoveEnvValue '[LA,Excel]') -join ',') | Should -Be 'LA,Excel'
        ConvertFrom-SIDataMoveEnvValue 'westeurope' | Should -Be 'westeurope'
        (ConvertTo-SIDataMoveTyped -Value 'yes' -Type 'bool').Text | Should -Be 'true'
        (ConvertTo-SIDataMoveTyped -Value 'abc' -Type 'int').Ok | Should -BeFalse
        (ConvertTo-SIDataMoveTyped -Value 'abc' -Type 'int').Text | Should -Not -Be (ConvertTo-SIDataMoveTyped -Value 'abd' -Type 'int').Text
    }
}

Describe 'F3113 the 3.1.113 internal hold: the Risk Analysis order, the scale-out worker, a beaten row, the code (pure)' {
    It 'the internal shape (two producers + the Detailed worker), NO stored row: no difference; Log Analytics stays on, the AI summary stays off' {
        $r = Invoke-PlanCompare -Jobs (Get-InternalWithWorker)
        Format-Diffs $r.Cmp | Should -BeNullOrEmpty
        @($r.Plan.Unresolved | Where-Object { $_.Name -in 'SendToLogAnalytics', 'BuildSummaryByAI' }).Count | Should -Be 0
        $s = @($r.Plan.Items | Where-Object { $_.Name -eq 'SendToLogAnalytics' -and $_.Group -eq 'risk-analysis' })[0]
        $s.Today | Should -BeTrue; $s.TodaySource | Should -Be 'job:SI_RA_SEND_TO_LOG_ANALYTICS'
        @($r.Plan.Imports | Where-Object { $_.Name -eq 'SendToLogAnalytics' -and $_.Scope -eq 'engine:risk-analysis' })[0].Value | Should -BeTrue
        $b = @($r.Plan.Imports | Where-Object { $_.Name -eq 'BuildSummaryByAI' })
        $b.Count | Should -Be 1 -Because 'the producers'' value only -- the worker is no reader of it'
        $b[0].Scope | Should -Be 'engine:risk-analysis'; $b[0].Value | Should -BeFalse
        @($r.Cmp | Where-Object { $_.Name -eq 'BuildSummaryByAI' -and $_.Scope -eq 'engine:risk-analysis' })[0].After | Should -BeFalse
    }
    It 'the internal shape WITH the #830 solution row SendToLogAnalytics = false: the runs used the row (it beat the job value), nothing changes, nothing is imported for it' {
        $r = Invoke-PlanCompare -Jobs (Get-InternalWithWorker) -Rows @($script:Row830)
        Format-Diffs $r.Cmp | Should -BeNullOrEmpty
        $s = @($r.Plan.Items | Where-Object { $_.Name -eq 'SendToLogAnalytics' -and $_.Group -eq 'risk-analysis' })[0]
        $s.TodaySource | Should -Be 'sql:solution' -Because 'Start-RiskAnalysisInContainer.ps1 applies the settings layer (:380) after the job values (:162)'
        $s.Today | Should -BeFalse
        @($r.Plan.Imports | Where-Object { $_.Name -eq 'SendToLogAnalytics' }).Count | Should -Be 0 -Because 'every group ran with the stored row'
        foreach ($c in @($r.Cmp | Where-Object { $_.Name -eq 'SendToLogAnalytics' })) { $c.Same | Should -BeTrue; $c.After | Should -BeFalse -Because $c.Scope }
    }
    It 'the Risk Analysis job values: a stored engine row beats SI_RA_SEND_MAIL; without a row the job value beats SI_CFG_' {
        $jobs = Get-Fixture 'pro-jobs'
        $r = Invoke-PlanCompare -Jobs $jobs -Rows @([pscustomobject]@{ Name = 'SendMail'; Scope = 'engine:risk-analysis'; ValueJson = 'false'; KeyVaultSecretName = $null }) -Reads (New-Reads)
        $it = @($r.Plan.Items | Where-Object { $_.Name -eq 'SendMail' -and $_.Group -eq 'risk-analysis' })[0]
        $it.TodaySource | Should -Be 'sql:engine:risk-analysis'; $it.Today | Should -BeFalse
        Format-Diffs $r.Cmp | Should -BeNullOrEmpty
        $ra = @($jobs | Where-Object { $_.name -eq 'caj-si-risk-analysis-detailed' })[0]
        Set-JobEnv $ra 'SI_CFG_SendMail' 'false'
        $r2 = Invoke-PlanCompare -Jobs $jobs -Reads (New-Reads)
        @($r2.Plan.Items | Where-Object { $_.Name -eq 'SendMail' -and $_.Group -eq 'risk-analysis' })[0].TodaySource | Should -Be 'job:SI_RA_SEND_MAIL'
        @($r2.Plan.Imports | Where-Object { $_.Name -eq 'SendMail' -and $_.Scope -eq 'engine:risk-analysis' })[0].Value | Should -BeTrue
    }
    It 'the worker: its values never decide; a key it reads with another value than its producer is recorded ruled (Same), never a hold' {
        $jobs = Get-InternalWithWorker
        foreach ($j in @($jobs | Where-Object { $_.name -like 'caj-si-risk-analysis*' })) { Set-JobEnv $j 'SI_RA_AUTO_BUCKET_MAX' '1000' }
        Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-raworker-detailed' })[0] 'SI_RA_AUTO_BUCKET_MAX' '2000'
        $r = Invoke-PlanCompare -Jobs $jobs
        Format-Diffs $r.Cmp | Should -BeNullOrEmpty
        @($r.Plan.Imports | Where-Object { $_.Name -eq 'AutoBucketMax' -and $_.Scope -eq 'engine:risk-analysis' })[0].Value | Should -Be 1000
        $w = @($r.Cmp | Where-Object { $_.Name -eq 'AutoBucketMax' -and $_.AfterSource -eq 'ruled: worker follows its producer' })
        $w.Count | Should -Be 1; $w[0].Same | Should -BeTrue; $w[0].Before | Should -Be 2000; $w[0].BeforeSource | Should -Be 'job:caj-si-raworker-detailed'
        @($r.Cmp | Where-Object { $_.AfterSource -like 'ruled: worker*' -and $_.Name -in 'SendToLogAnalytics', 'SendMail', 'BuildSummaryByAI', 'SI_RiskAnalysis_TableName_Summary', 'SI_RiskAnalysis_TableName_Detailed' }).Count | Should -Be 0 -Because 'a key the worker never reads is not even recorded'
        # a worker ALONE carrying a value: nothing is imported from it
        $solo = Get-InternalWithWorker
        foreach ($j in @($solo | Where-Object { $_.name -like 'caj-si-risk-analysis*' })) { Remove-JobEnv $j @('SI_RA_BUILD_SUMMARY_BY_AI', 'SI_CFG_BuildSummaryByAI') }
        $r2 = Invoke-PlanCompare -Jobs $solo
        @($r2.Plan.Imports | Where-Object { $_.Name -eq 'BuildSummaryByAI' }).Count | Should -Be 0
        Format-Diffs $r2.Cmp | Should -BeNullOrEmpty
    }
    It 'two PRODUCERS that disagree (no stored row) still hold -- the worker rule is no blanket' {
        $jobs = Get-InternalWithWorker
        Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-risk-analysis' })[0] 'SI_RA_BUILD_SUMMARY_BY_AI' '1'
        $r = Invoke-PlanCompare -Jobs $jobs
        @($r.Plan.Unresolved | Where-Object { $_.Name -eq 'BuildSummaryByAI' -and $_.Group -eq 'risk-analysis' }).Count | Should -Be 1
        @($r.Plan.Unresolved | Where-Object { $_.Name -eq 'BuildSummaryByAI' })[0].Why | Should -Not -Match 'raworker' -Because 'the worker is not one of the jobs that disagree'
        # ...and a stored row both read settles it: no hold
        $r2 = Invoke-PlanCompare -Jobs $jobs -Rows @([pscustomobject]@{ Name = 'BuildSummaryByAI'; Scope = 'solution'; ValueJson = 'false'; KeyVaultSecretName = $null })
        Format-Diffs $r2.Cmp | Should -BeNullOrEmpty
    }
    It 'a job value that beat a SOLUTION row: an engine row keeps it (the solution row untouched), recorded ruled -- no hold' {
        $r = Invoke-PlanCompare -Jobs (Get-Fixture 'pro-jobs') -Rows @([pscustomobject]@{ Name = 'SI_AssetLimit_Endpoint'; Scope = 'solution'; ValueJson = '100'; KeyVaultSecretName = $null }) -Reads (New-Reads)
        Format-Diffs $r.Cmp | Should -BeNullOrEmpty
        $im = @($r.Plan.Imports | Where-Object { $_.Name -eq 'SI_AssetLimit_Endpoint' })
        $im.Count | Should -Be 1; $im[0].Scope | Should -Be 'engine:endpoint'; $im[0].Value | Should -Be 500
        @($r.Plan.Imports | Where-Object { $_.Name -eq 'SI_AssetLimit_Endpoint' -and $_.Scope -eq 'solution' }).Count | Should -Be 0
        $c = @($r.Cmp | Where-Object { $_.Name -eq 'SI_AssetLimit_Endpoint' })[0]
        $c.Same | Should -BeTrue; $c.Before | Should -Be 500; $c.After | Should -Be 500; $c.AfterSource | Should -Be 'ruled: engine row keeps the job value'
    }
    It 'review 3.1.114 B1: a job value that beat a row at its OWN engine scope HOLDS (a deliberate override) -- the asset limit and the Log Analytics sinks; the row unchanged' {
        $jobs = Get-Fixture 'pro-jobs'
        foreach ($j in @($jobs | Where-Object { $_.name -like 'caj-si-endpoint-*' })) { Set-JobEnv $j 'SI_SINKS' 'LA' }
        $rows = @([pscustomobject]@{ Name = 'SI_AssetLimit_Endpoint'; Scope = 'engine:endpoint'; ValueJson = '100'; KeyVaultSecretName = $null }
                  [pscustomobject]@{ Name = 'SI_Sinks_Endpoint'; Scope = 'engine:endpoint'; ValueJson = '["Excel"]'; KeyVaultSecretName = $null })
        $r = Invoke-PlanCompare -Jobs $jobs -Rows $rows -Reads (New-Reads)
        @($r.Plan.Imports | Where-Object { $_.Name -in 'SI_AssetLimit_Endpoint', 'SI_Sinks_Endpoint' }).Count | Should -Be 0 -Because 'an existing row is never changed'
        foreach ($n in 'SI_AssetLimit_Endpoint', 'SI_Sinks_Endpoint') {
            $a = @($r.Cmp | Where-Object { $_.Name -eq $n })[0]
            $a.Same | Should -BeFalse -Because "${n}: the job's value beat the stored engine row -- support decides"
            $a.AfterSource | Should -Not -BeLike 'ruled:*'
            $a.Why | Should -Match 'deliberate override'
        }
        @($r.Cmp | Where-Object { $_.AfterSource -like 'ruled: the stored row*' }).Count | Should -Be 0
    }
    It 'review 3.1.114 B1: the updater''s <EnvName> beat a different solution row -- HOLDS, never switched silently' -ForEach @(
        @{ EnvName = 'SI_UPDATER_BLOCK'; Job = 'engine'; Row = '["web"]' }
        @{ EnvName = 'SI_UPDATER_SELF_UPDATE'; Job = 'off'; Row = 'true' }
        @{ EnvName = 'SI_UPDATER_WAIT_MINUTES'; Job = '45'; Row = '30' }
        @{ EnvName = 'SI_UPDATER_WEB_APP_MOVE'; Job = 'off'; Row = 'true' }
        @{ EnvName = 'SI_UPDATER_SEND_RUNNING_VERSION'; Job = 'off'; Row = 'true' }
        @{ EnvName = 'SI_UPDATER_KEDA_CONVERT'; Job = 'off'; Row = 'true' }
        @{ EnvName = 'SI_UPDATER_AI_SETTINGS'; Job = 'job-value'; Row = '"row-value"' }
        @{ EnvName = 'SI_UPDATER_IDENTITY_CLEANUP'; Job = 'off'; Row = 'true' }
        @{ EnvName = 'SI_UPDATER_SOURCE'; Job = 'community'; Row = '"invardia"' }
    ) {
        $key = if ($EnvName -eq 'SI_UPDATER_SOURCE') { 'SI_Updater_Source' } else { [string]@(Get-SIDataMoveMap -Catalog $script:Catalog | Where-Object { $_.Env -eq $EnvName })[0].Key }
        $key | Should -Not -BeNullOrEmpty -Because "$EnvName is in the catalog's map"
        $jobs = Get-Fixture 'pro-jobs'
        Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-updater' })[0] $EnvName $Job
        $r = Invoke-PlanCompare -Jobs $jobs -Rows @([pscustomobject]@{ Name = $key; Scope = 'solution'; ValueJson = $Row; KeyVaultSecretName = $null }) -Reads (New-Reads)
        $c = @($r.Cmp | Where-Object { $_.Name -eq $key -and $_.Scope -eq 'solution' })
        $c.Count | Should -BeGreaterThan 0
        $c[0].Same | Should -BeFalse -Because "$EnvName ($Job) beat the row ($Row) in 3.1.111; the row must not take over silently"
        $c[0].AfterSource | Should -Not -BeLike 'ruled:*'
        @($r.Plan.Imports | Where-Object { $_.Name -eq $key }).Count | Should -Be 0
    }
    It 'review 3.1.114: a secret as the scale-out worker''s job value is flagged (unresolved), once' {
        $jobs = Get-InternalWithWorker
        # (every shipped secret has a secret-looking name -- refused before 3.1.111 already; a catalog secret with a plain name
        # is what the 'secret' class catches, so the case adds one)
        $sec = 'SI_Example_Webhook'
        $cat = @($script:Catalog) + @([pscustomobject]@{ name = $sec; type = 'secret'; default = $null; secret = $true; engines = @() })
        $catBy = @{}; foreach ($s in $cat) { $catBy[[string]$s.name] = $s }
        Get-SIDataMoveClass -Name $sec -CatalogByName $catBy | Should -Be 'secret'
        Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-raworker-detailed' })[0] ('SI_CFG_' + $sec) 'plain-value'
        $p = New-SIDataMovePlan -Jobs $jobs -Rows @() -Catalog $cat -Retired $script:Retired -Reads $script:TreeReads
        @($p.Unresolved | Where-Object { $_.Name -eq $sec -and $_.Group -eq 'risk-analysis' }).Count | Should -Be 1
    }
    It 'review 3.1.114 S1: not connected to Invardia, the hold text says the update waits and where to get help -- never that support gets a report' {
        $d = @([pscustomobject]@{ Name = 'SI_AssetLimit_Endpoint'; Scope = 'engine:endpoint'; Where = 'settings' })
        $t = Get-SIDataMoveHoldText -Differences $d -Connected $false
        $t | Should -Match 'not connected to Invardia'; $t | Should -Match 'update waits'; $t | Should -Match 'SecurityInsight support'
        $t | Should -Not -Match 'Invardia support gets'; $t | Should -Not -Match 'nothing for you to do'
        (Get-SIDataMoveHoldText -Differences $d) | Should -Match 'nothing for you to do' -Because 'connected is the default'
        # S1b: on the Community route the SENDING updater decides whether a report goes out -- the text names both cases
        $c = Get-SIDataMoveHoldText -Differences $d -Connected $null
        $c | Should -Match 'if this install is connected to Invardia, nothing for you to do'; $c | Should -Match 'if it is not connected, no report goes out: the update waits'
        $src0 = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1'))
        $src0 | Should -Match ([regex]::Escape("`$connNow = if (`$routeRow -and [string]`$routeRow.Before -eq 'community') { `$null } else { `$true }")) -Because 'the engine jobs'' consent is not what the sending updater checks'
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1'))
        $src | Should -Match ([regex]::Escape('Get-SIDataMoveHoldText -Differences $diffs -Connected $connNow')) -Because 'the pre-roll passes whether the install is connected'
        $e = @(([IO.File]::ReadAllText((Join-Path $script:SIRoot 'data-model\errors.locked.json')) | ConvertFrom-Json) | Where-Object { $_.code -eq 'si-upd-0828' })[0]
        $e.customerText | Should -Match 'not connected to Invardia, no report goes out'
    }
    It 'the code: a data-move hold is si-upd-0828 (never a forced-cancel code); support acts, the customer does nothing' {
        $t = Get-SIDataMoveHoldText -Differences @([pscustomobject]@{ Name = 'SI_AssetLimit_Endpoint'; Scope = 'engine:endpoint'; Where = 'settings' })
        $t | Should -Match 'nothing for you to do'; $t | Should -Match 'Invardia support'; $t | Should -Not -Match 'Settings page'
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1'))
        $src | Should -Not -Match 'si-flow-\d{4}' -Because 'si-flow-1207 is the forced-cancel code (engine\_shared\SI-ForceUpdate.ps1), never the settings move''s'
        @([regex]::Matches($src, "& \`$hold '(si-[a-z]+-\d{4})'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique) | Should -Be @('si-upd-0828', 'si-upd-0829')
        $copies = foreach ($f in 'data-model\errors.locked.json', 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json') { [IO.File]::ReadAllText((Join-Path $script:SIRoot $f)) }
        $copies[0] | Should -BeExactly $copies[1]
        $e = @(($copies[0] | ConvertFrom-Json) | Where-Object { $_.code -eq 'si-upd-0828' })[0]
        $e.whoActs | Should -Be 'support'; $e.action | Should -Be 'support'
        @($e.steps | Where-Object { $_.who -ne 'support' }).Count | Should -Be 0
        $e.customerText | Should -Match 'Nothing is needed from you'; $e.customerText | Should -Not -Match 'Settings page'
    }
}

Describe 'T6 the edition evidence order and the conflict (pure)' {
    It 'licence pro beats a community tag (conflict, both named)' {
        $r = Resolve-SIDataMoveEdition -Current '' -Licence '{"status":"Valid","sku":"Pro-Enterprise","tenantOk":true}' -RgTag 'community'
        $r.Edition | Should -Be 'pro'; $r.Decider | Should -Be 'licence'; $r.Conflict | Should -BeTrue
        $r.Reason | Should -Match 'resource group tag said community'
    }
    It 'no licence: SI_CFG_SI_Edition (2) beats the tag (3); the tag beats SI_UPDATER_SOURCE (4)' {
        (Resolve-SIDataMoveEdition -JobEditions @('community') -RgTag 'pro').Edition | Should -Be 'community'
        (Resolve-SIDataMoveEdition -RgTag 'pro' -Source @('community')).Edition | Should -Be 'pro'
        (Resolve-SIDataMoveEdition -Source @('community')).Edition | Should -Be 'community'
    }
    It 'a licence that does not name this tenant, is expired or is not Pro is never Pro evidence; an install key never decides (Q3)' {
        (Resolve-SIDataMoveEdition -Licence '{"status":"Valid","sku":"Pro","tenantOk":null}' -Source @('community') -HasInstallKey $true).Edition | Should -Be 'community'
        (Resolve-SIDataMoveEdition -Licence '{"status":"Expired","sku":"Pro","tenantOk":true}' -Source @('community')).Edition | Should -Be 'community'
        (Resolve-SIDataMoveEdition -Licence '{"status":"Valid","sku":"Community","tenantOk":true}').Unknown | Should -BeTrue
    }
    It 'nothing at all: no row, the unknown alert' {
        $r = Resolve-SIDataMoveEdition
        $r.Write | Should -BeFalse; $r.Unknown | Should -BeTrue
    }
    It 'a recorded pro is never lowered; a recorded community is raised only by a valid Pro licence' {
        (Resolve-SIDataMoveEdition -Current 'pro' -JobEditions @('community') -Source @('community')).Write | Should -BeFalse
        (Resolve-SIDataMoveEdition -Current 'community' -RgTag 'pro').Write | Should -BeFalse
        $u = Resolve-SIDataMoveEdition -Current 'community' -Licence '{"status":"Grace","sku":"Pro-Business","tenantOk":true}'
        $u.Write | Should -BeTrue; $u.Edition | Should -Be 'pro'
    }
    It 'the derived rows: a recorded edition that would change the update route or the connection is a difference' {
        $d = Get-SIDataMoveDerivedRows -HasLicence $false -RgTag 'community' -SourceCommunity $false -EditionAfter 'pro' -RingPresent $false
        @($d | Where-Object { $_.Name -eq '(effective) update route' })[0].Same | Should -BeFalse
        $ok = Get-SIDataMoveDerivedRows -HasLicence $false -RgTag 'community' -SourceCommunity $true -EditionAfter 'community' -RingPresent $true -RingToday 3 -RingAfter 3
        @($ok | Where-Object { -not $_.Same }).Count | Should -Be 0
    }
    It 'B1 (review 3.1.112): a Community install whose ENGINE jobs said yes to Connect -- connected today and after, no hold, no ruled note' {
        $p = New-SIDataMovePlan -Jobs (Get-Fixture 'guided-3111-community-jobs') -Rows @() -Catalog $script:Catalog -Reads (New-Reads)
        Get-SIDataMoveConsentToday -Plan $p | Should -BeTrue -Because 'the engine jobs carry SI_CFG_SI_Invardia_Connect = on'
        @($p.Items | Where-Object { $_.Name -eq 'SI_Invardia_Connect' -and $_.Group -eq 'updater' }).Count | Should -Be 0 -Because 'a 3.1.111 updater carries no consent'
        $d = Get-SIDataMoveDerivedRows -HasLicence $false -SourceCommunity $true -EditionAfter 'community' -ConsentToday (Get-SIDataMoveConsentToday -Plan $p) -ConsentAfter $true -RingPresent $false
        $c = @($d | Where-Object { $_.Name -eq '(effective) connected to Invardia' })[0]
        $c.Before | Should -BeTrue; $c.After | Should -BeTrue; $c.Same | Should -BeTrue; $c.Why | Should -BeNullOrEmpty
        @($d | Where-Object { -not $_.Same }).Count | Should -Be 0
    }
    It 'B1 / B-11: the ruling is visible, never a hold -- Pro with consent off is connected (ruled), Community without a consent row is not' {
        $pro = @(Get-SIDataMoveDerivedRows -HasLicence $true -EditionAfter 'pro' -ConsentToday $false -ConsentAfter $false -RingPresent $false | Where-Object { $_.Name -eq '(effective) connected to Invardia' })[0]
        $pro.Before | Should -BeFalse; $pro.After | Should -BeTrue; $pro.Same | Should -BeTrue
        $pro.AfterSource | Should -Be 'ruled: a Pro install is always connected'
        $com = @(Get-SIDataMoveDerivedRows -HasLicence $true -EditionAfter 'community' -ConsentToday $null -ConsentAfter $null -RingPresent $false | Where-Object { $_.Name -eq '(effective) connected to Invardia' })[0]
        $com.Before | Should -BeTrue -Because 'a licence routed it to Invardia'; $com.After | Should -BeFalse; $com.Same | Should -BeTrue
        $com.AfterSource | Should -Match '^ruled: '
        # the result row keeps the source within its column (64)
        foreach ($r in $pro, $com) { $r.AfterSource.Length | Should -BeLessOrEqual 64 }
    }
}

Describe 'T8 / T9 / T10 secrets, the strip names and the env PATCH body (pure)' {
    It 'T8: the snapshot keeps names; a Key Vault reference by its NAME; a secret-looking name or a secret-shaped value is redacted' {
        $u = (Get-Fixture 'pro-jobs') | Where-Object { $_.name -eq 'caj-si-updater' }
        $s = ConvertTo-SIDataMoveSnapshotJson -Job $u
        $s | Should -Not -Match 'PlainSecretValue'
        $s | Should -Not -Match 'eyJhbGci'
        $o = @($s | ConvertFrom-Json)
        @($o | Where-Object { $_.name -eq 'SI_UPDATER_CERT_PFX_B64' })[0].secretRef | Should -Be 'updater-pfx'
        @($o | Where-Object { $_.name -eq 'SI_UPDATER_CERT_PASSWORD' })[0].redacted | Should -BeTrue
        @($o | Where-Object { $_.name -eq 'SI_UPDATER_RING' })[0].value | Should -Be '2'
    }
    It 'T9: the strip never names a job value this release still reads, and keeps SI_CFG_* while a reader of them is left' {
        $j = (Get-Fixture 'pro-jobs') | Where-Object { $_.name -eq 'caj-si-endpoint-producer' }
        @(Get-SIDataMoveStripNames -Job $j -Reads (New-Reads -Env 'SI_ASSET_LIMIT')) | Should -Not -Contain 'SI_ASSET_LIMIT'
        @(Get-SIDataMoveStripNames -Job $j -Reads (New-Reads -CfgImport 1) | Where-Object { $_ -like 'SI_CFG_*' }).Count | Should -Be 0
        @(Get-SIDataMoveStripNames -Job $j -Reads (New-Reads -Cfg 'SI_Invardia_Connect') | Where-Object { $_ -like 'SI_CFG_*' }).Count | Should -Be 0
        $all = @(Get-SIDataMoveStripNames -Job $j -Reads (New-Reads))
        $all | Should -Contain 'SI_ASSET_LIMIT'; $all | Should -Contain 'SI_CFG_AI_MaxAttempts'
        $all | Should -Not -Contain 'SI_ENGINE'; $all | Should -Not -Contain 'OPENAI_APIKEY'; $all | Should -Not -Contain 'SI_STORAGE_ACCOUNT'
    }
    It 'T9 on this tree: every name the strip would take off a fixture job is read by no code of this release' {
        $reads = Get-SIDataMoveTreeReads -Root $script:SIRoot
        foreach ($j in (Get-Fixture 'pro-jobs')) {
            foreach ($n in @(Get-SIDataMoveStripNames -Job $j -Reads $reads)) {
                if ($n -like 'SI_CFG_*') { ($reads.CfgImport -eq 0 -and $reads.Cfg.Count -eq 0) | Should -BeTrue -Because "$n is taken off only when nothing reads SI_CFG_" }
                else { $reads.Env.Contains($n) | Should -BeFalse -Because "$n is still read by this release" }
            }
        }
    }
    It 'the pointer helpers (branch C''s spec): the pointer names; every SI_CFG_ off, everything else byte for byte, Key Vault references kept' {
        @(Get-SIJobPointerEnvArgs -Server 'server' -Database 'd') | Should -Be @('SI_SQL_SERVER=server.database.windows.net', 'SI_SQL_DATABASE=d')   # C's helper completes a short server name
        @(Get-SIJobPointerEnvArgs -Server 'server.database.windows.net' -Database 'd' -KeyVault 'k') | Should -Be @('SI_SQL_SERVER=server.database.windows.net', 'SI_SQL_DATABASE=d', 'SI_KEY_VAULT=k')
        $j = (Get-Fixture 'pro-jobs') | Where-Object { $_.name -eq 'caj-si-risk-analysis-detailed' }
        $before = @($j.properties.template.containers[0].env)
        $after = @((ConvertTo-SIJobPointerEnv -Env $before -Server 's' -Database 'd' -KeyVault 'k').Env)   # C's helper: @{ Env; Removed; Set }
        @($after | Where-Object { $_.name -like 'SI_CFG_*' }).Count | Should -Be 0
        foreach ($e in @($before | Where-Object { $_.name -notlike 'SI_CFG_*' })) { (@($after | Where-Object { $_.name -eq $e.name })[0] | ConvertTo-Json -Compress) | Should -Be ($e | ConvertTo-Json -Compress) }
        @($after | Where-Object { $_.name -eq 'SMTP_PASSWORD' })[0].secretRef | Should -Be 'smtp-password'
    }
    It 'T10: the env PATCH changes only the env -- the image, the trigger, the secrets and the resources as read' {
        $j = (Get-Fixture 'pro-jobs') | Where-Object { $_.name -eq 'caj-si-identity' }
        $b = New-SIDataMoveEnvPatchBody -Job $j -Pointer ([pscustomobject]@{ Server = 's'; Database = 'd'; KeyVault = 'k' }) -PointerOnly -Remove @('SI_STORAGE_ACCOUNT') | ConvertFrom-Json
        $b.PSObject.Properties.Name | Should -Be @('properties')
        $b.properties.PSObject.Properties.Name | Should -Be @('template')
        $b.properties.template.containers[0].image | Should -Be $j.properties.template.containers[0].image
        $b.properties.template.containers[0].resources.memory | Should -Be '2Gi'
        @($b.properties.template.containers[0].env | Where-Object { $_.name -eq 'SI_SQL_SERVER' }).Count | Should -Be 1
    }
    It 'the hold text names settings and scopes, never a value' {
        $t = Get-SIDataMoveHoldText -Differences @([pscustomobject]@{ Name = 'SI_AssetLimit_Endpoint'; Scope = 'engine:endpoint'; Before = 500; After = 0; Where = 'settings' })
        $t | Should -Match 'SI_AssetLimit_Endpoint \(engine:endpoint\)'
        $t | Should -Not -Match '500'
        # (fix 3.1.113) si-upd-0828 is support's: the customer is never sent anywhere
        $t | Should -Match 'nothing for you to do'
        $t | Should -Not -Match 'Settings page'
    }
    It 'B2: the hold text never sends a customer to a Settings field that does not exist' {
        $t = Get-SIDataMoveHoldText -Differences @([pscustomobject]@{ Name = 'SI_LedgerDatabase'; Scope = 'install'; Where = 'support' }, [pscustomobject]@{ Name = 'SI_Operator_Note'; Scope = 'engine:endpoint' })
        $t | Should -Not -Match 'Settings page'
        $t | Should -Match 'nothing for you to do'
        $c = Get-SIDataMoveHoldText -Differences @([pscustomobject]@{ Name = 'SI_VulnSync_* (vulnerability connector)'; Scope = 'connector'; Where = 'connectors' })
        $c | Should -Match 'nothing for you to do'; $c | Should -Not -Match 'Settings page'
        # the compare marks each row: a catalog name -> settings, a name the catalog has not got -> support
        $p = New-SIDataMovePlan -Jobs (Get-Fixture 'pro-jobs') -Rows @() -Catalog $script:Catalog -Reads (New-Reads -Globals 'SI_Operator_Note')
        $cmp = Get-SIDataMoveCompare -Plan $p -RowsAfter @() -Catalog $script:Catalog
        @($cmp | Where-Object { $_.Name -eq 'SI_Operator_Note' -and -not $_.Same })[0].Where | Should -Be 'support'
        @($cmp | Where-Object { -not $_.PSObject.Properties['Where'] }).Count | Should -Be 0
    }
    It 'B2: the six guided-install names have a home -- the install record or the close-loop''s connector -- never unknown' {
        foreach ($n in 'SI_LedgerSqlServer', 'SI_LedgerDatabase', 'SI_Management_AppId') { Get-SIDataMoveClass -Name $n -CatalogByName @{} | Should -Be 'install-record' -Because $n }
        foreach ($n in 'SI_VulnSync_Target', 'SI_VulnSync_SqlServer', 'SI_VulnSync_SqlDatabase', 'SI_VulnSync_AllowCreate', 'SI_VulnSync_AllowClose') { Get-SIDataMoveClass -Name $n -CatalogByName @{} | Should -Be 'connector' -Because $n }
        # the record keys the guided install writes (setup) and the move writes are the same ones the readers set as globals
        foreach ($k in 'SI_LedgerSqlServer', 'SI_LedgerDatabase', 'SI_Management_AppId') { @((Get-SIInstallWiringKeys).Values) | Should -Contain $k }
    }
    It 'B2 on REAL shapes and the REAL code scan: a Community guided install (3.1.111 writers) and the internal install plan with nothing unresolved' {
        $script:TreeReads.Files | Should -BeGreaterThan 300 -Because 'the scan reads the release''s own engine, container, auth and setup code'
        foreach ($f in 'guided-3111-community-jobs', 'internal-3111-jobs') {
            $p = New-SIDataMovePlan -Jobs (Get-Fixture $f) -Rows @() -Catalog $script:Catalog -Retired $script:Retired -Reads $script:TreeReads
            (@($p.Unresolved | ForEach-Object { '{0} [{1}]: {2}' -f $_.Name, $_.Group, $_.Why }) -join "`n") | Should -BeNullOrEmpty -Because "$f must not hold"
            @($p.Wiring.Keys) | Sort-Object | Should -Be @('SI_LedgerDatabase', 'SI_LedgerSqlServer', 'SI_Management_AppId') -Because $f
            @($p.Connector.Keys) | Should -Contain 'SI_VulnSync_Target'
            foreach ($n in $p.Wiring.Keys) { @($p.Wiring[$n]).Count | Should -Be 1 -Because "every engine job of $f carries one $n" }
        }
        # (the real 3.1.111 shape: SI_CFG_SI_RA_Findings on the Detailed Risk Analysis job only, = the shipped default -- the group agrees)
        $j = Get-Fixture 'internal-3111-jobs'
        @(Get-EnvNames ($j | Where-Object { $_.name -eq 'caj-si-risk-analysis-detailed' })) | Should -Contain 'SI_CFG_SI_RA_Findings'
        @(Get-EnvNames ($j | Where-Object { $_.name -eq 'caj-si-risk-analysis' })) | Should -Not -Contain 'SI_CFG_SI_RA_Findings'
    }
    It 'B2: the close-loop values make the import''s own connector row (#865 rules); the record keeps every key on the updater''s write' {
        $one = ConvertTo-SIConnectorImportDefinition -Values @{ SI_VulnSync_Target = 'Sql'; SI_VulnSync_SqlServer = 'server.database.windows.net'; SI_VulnSync_SqlDatabase = 'sqldb-si-pro' }
        $one.Definition.Name | Should -Be 'vulnerability-sql'; $one.Definition.Mode | Should -Be 'apply'
        $one.Definition.AllowCreate | Should -BeTrue; $one.Definition.AllowClose | Should -BeTrue
        ($one.Definition.SettingsJson | ConvertFrom-Json).database | Should -Be 'sqldb-si-pro'
        (ConvertTo-SIConnectorImportDefinition -Values @{ SI_VulnSync_Target = 'none' }).Definition | Should -BeNullOrEmpty
        $r = New-SIInstallNamesRecord -Names @{ web = 'ca-si-management' } -Current '{"web":"ca-si-management","ledgerSqlServer":"server.database.windows.net","ledgerDatabase":"sqldb-si-identity","managementAppId":"00000000-0000-0000-0000-000000000001","recordedUtc":"2026-12-01T00:00:00Z"}'
        $r.Record.ledgerDatabase | Should -Be 'sqldb-si-identity'; $r.Record.ledgerSqlServer | Should -Be 'server.database.windows.net'; $r.Record.managementAppId | Should -Not -BeNullOrEmpty
        $w = Get-SIInstallWiring -Record $r.Record -ConnectorSettings '{"server":"server.database.windows.net","database":"sqldb-si-pro"}'
        $w['SI_LedgerDatabase'] | Should -Be 'sqldb-si-identity'; $w['SI_VulnSync_SqlDatabase'] | Should -Be 'sqldb-si-pro'
    }
    It 'B2 fix (B004): the close-loop is armed EXACTLY as 3.1.111 ran its settings fallback (8bdb579684 SI-ContainerConfig + Invoke-SIVulnLoop)' {
        # with its database (every 3.1 install): plan only when SI_VulnSync_Run = plan (unset = apply); create / close never armed
        $a = Get-SIDataMoveVulnArming -ProDatabase $true -Values @{ SI_VulnSync_Run = 'apply'; SI_VulnSync_AllowCreate = 'true'; SI_VulnSync_AllowClose = 'true' }
        $a.Mode | Should -Be 'apply'; $a.AllowCreate | Should -BeFalse; $a.AllowClose | Should -BeFalse
        (Get-SIDataMoveVulnArming -ProDatabase $true -Values @{ SI_VulnSync_Run = ' Plan ' }).Mode | Should -Be 'whatif'
        (Get-SIDataMoveVulnArming -ProDatabase $true -Values @{}).Mode | Should -Be 'apply'
        # without one: SI_VulnSync_Run, else SI_Cmdb_Run; not apply (unset too) = plan; create, else SI_Cmdb_AllowCreate; close as set
        $b = Get-SIDataMoveVulnArming -ProDatabase $false -Values @{}
        $b.Mode | Should -Be 'whatif'; $b.AllowCreate | Should -BeFalse; $b.AllowClose | Should -BeFalse
        $c = Get-SIDataMoveVulnArming -ProDatabase $false -Values @{ SI_VulnSync_Run = 'apply'; SI_VulnSync_AllowCreate = 'true'; SI_VulnSync_AllowClose = 'false' }
        $c.Mode | Should -Be 'apply'; $c.AllowCreate | Should -BeTrue; $c.AllowClose | Should -BeFalse
        $d = Get-SIDataMoveVulnArming -ProDatabase $false -Values @{ SI_Cmdb_Run = 'apply'; SI_Cmdb_AllowCreate = $true; SI_VulnSync_AllowClose = $true }
        $d.Mode | Should -Be 'apply'; $d.AllowCreate | Should -BeTrue; $d.AllowClose | Should -BeTrue
        # the REAL 3.1.111 shapes: one close-loop job, and it ran with its database
        foreach ($f in 'guided-3111-community-jobs', 'internal-3111-jobs') {
            $p = New-SIDataMovePlan -Jobs (Get-Fixture $f) -Rows @() -Catalog $script:Catalog -Retired $script:Retired -Reads $script:TreeReads
            $p.VulnRun.Jobs | Should -Be 1 -Because $f; $p.VulnRun.ProDatabase | Should -BeTrue -Because $f
        }
    }
    It 'B2 fix (B004): the connector row keeps the 3.1.111 arming; no target / no close-loop job = no row; a row that reads back otherwise HOLDS' {
        $script:FillRows = New-Object System.Collections.Generic.List[object]
        $store = [pscustomobject]@{ Name = 'fake'; Invoke = { param($sql, $p, $mode) if ($sql -match 'FROM cfg\.Connector') { $script:FillRows.ToArray() } } }
        $script:FillForce = $null
        Mock Set-SIConnector {
            $d = $Definition
            $script:FillRows.Add([pscustomobject]@{ Name = $d['Name']; Kind = $d['Kind']; Direction = $d['Direction']; Enabled = [int][bool]$d['Enabled']
                Mode = $(if ($script:FillForce) { 'apply' } else { $d['Mode'] }); AllowCreate = $(if ($script:FillForce) { 1 } else { [int][bool]$d['AllowCreate'] })
                AllowClose = $(if ($script:FillForce) { 1 } else { [int][bool]$d['AllowClose'] }); SettingsJson = $d['SettingsJson'] })
        }
        $vals = [ordered]@{ SI_VulnSync_Target = [string[]]@('Sql'); SI_VulnSync_SqlServer = [string[]]@('server.database.windows.net'); SI_VulnSync_SqlDatabase = [string[]]@('sqldb-si-pro')
                            SI_VulnSync_AllowCreate = [string[]]@('true'); SI_VulnSync_AllowClose = [string[]]@('true') }
        # report-only (3.1.111 with its database, Run = apply): apply, create off, close off -- never armed by the move
        $r = @(Invoke-SIDataMoveConnectorFill -Store $store -Values $vals -SettingValues @{ SI_VulnSync_Run = 'apply' } -Apply -ProDatabase $true -VulnJobs 1)
        $r.Count | Should -Be 1; $r[0].Same | Should -BeTrue -Because $r[0].Why
        $script:FillRows.Count | Should -Be 1
        $script:FillRows[0].Mode | Should -Be 'apply'; $script:FillRows[0].AllowCreate | Should -Be 0; $script:FillRows[0].AllowClose | Should -Be 0; $script:FillRows[0].Enabled | Should -Be 1
        $r[0].Before | Should -Be 'Sql: server.database.windows.net / sqldb-si-pro; apply, create off, close off'
        $r[0].After | Should -Be $r[0].Before
        # plan-only stays plan-only
        $script:FillRows.Clear()
        $r = @(Invoke-SIDataMoveConnectorFill -Store $store -Values $vals -SettingValues @{ SI_VulnSync_Run = 'plan' } -Apply -ProDatabase $true -VulnJobs 1)
        $r[0].Same | Should -BeTrue; $script:FillRows[0].Mode | Should -Be 'whatif'
        # the plan only (-Apply off): nothing written, the row it would make is named with its arming
        $script:FillRows.Clear()
        $r = @(Invoke-SIDataMoveConnectorFill -Store $store -Values $vals -SettingValues @{ SI_VulnSync_Run = 'plan' } -ProDatabase $true -VulnJobs 1)
        $script:FillRows.Count | Should -Be 0; $r[0].After | Should -Match 'whatif, create off, close off \(would be created\)'
        # an install that never synced gets no connector: no target, or no close-loop job
        $none = [ordered]@{ SI_VulnSync_Target = [string[]]@('None'); SI_VulnSync_SqlServer = [string[]]@('server.database.windows.net'); SI_VulnSync_SqlDatabase = [string[]]@('sqldb-si-pro') }
        $r = @(Invoke-SIDataMoveConnectorFill -Store $store -Values $none -SettingValues @{ SI_VulnSync_Run = 'apply' } -Apply -ProDatabase $true -VulnJobs 1)
        $r[0].Same | Should -BeTrue; $script:FillRows.Count | Should -Be 0
        $r = @(Invoke-SIDataMoveConnectorFill -Store $store -Values $vals -SettingValues @{ SI_VulnSync_Run = 'apply' } -Apply -ProDatabase $true -VulnJobs 0)
        $r[0].Same | Should -BeTrue; $r[0].AfterSource | Should -Match 'no close-loop job'; $script:FillRows.Count | Should -Be 0
        # the compare covers mode / create / close: a row that reads back armed (as the #865 rule would make it) is a difference
        $script:FillForce = $true
        $r = @(Invoke-SIDataMoveConnectorFill -Store $store -Values $vals -SettingValues @{ SI_VulnSync_Run = 'apply' } -Apply -ProDatabase $true -VulnJobs 1)
        $r[0].Same | Should -BeFalse; $r[0].Where | Should -Be 'connectors'
        $r[0].After | Should -Match 'apply, create on, close on'
        $r[0].Why | Should -Match 'mode, create, close'
        Should -Invoke Set-SIConnector -Times 3 -Exactly -Because "report-only, plan-only and the forced read-back write; no target / no job / the plan write nothing"
    }
    It 'security review 3.1.112 (later list): the move''s result rows and log lines redact by value SHAPE too, as the snapshot does' {
        $sas = 'https://stsi.blob.core.windows.net/x/y?sv=2024-11-04&sp=r&sig=SECRETSIG%3D'
        Test-SIDataMoveRowSecret -Row ([pscustomobject]@{ Name = 'SI_Telemetry_Endpoint'; Before = $sas; After = $null }) | Should -BeTrue
        Test-SIDataMoveRowSecret -Row ([pscustomobject]@{ Name = 'SI_InvardiaUpdate_BaseUrl'; Before = 'https://invardia.example/u'; After = $sas }) | Should -BeTrue
        Test-SIDataMoveRowSecret -Row ([pscustomobject]@{ Name = 'SMTPPassword'; Before = 'x'; After = 'y' }) | Should -BeTrue
        Test-SIDataMoveRowSecret -Row ([pscustomobject]@{ Name = 'AI_MaxAttempts'; Before = 3; After = 4 }) | Should -BeFalse
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1'))
        @([regex]::Matches($src, '\$secretish = Test-SIDataMoveRowSecret -Row')).Count | Should -Be 2 -Because 'the log line and the result row'
        $src | Should -Not -Match ([regex]::Escape('$secretish = Test-SIDataMoveSecretName'))
    }
    It 'the version marks: v3.1.111-abc and 3.1.111.4 are 3.1.111 or later; 3.1.110 is not' {
        Test-SIDataMoveVersionAtLeast -Version 'v3.1.111-abc' -Release '3.1.111' | Should -BeTrue
        Test-SIDataMoveVersionAtLeast -Version '3.1.111.4' -Release '3.1.111' | Should -BeTrue
        Test-SIDataMoveVersionAtLeast -Version '3.1.110' -Release '3.1.111' | Should -BeFalse
        Test-SIDataMoveVersionAtLeast -Version '' -Release '3.1.111' | Should -BeFalse
    }
}

Describe 'W wiring: where the steps sit' {
    BeforeAll { $script:Upd = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1')) }
    It '1d runs before the job list the roll reads and before the build; a hold exits 1 with its recorded failure' {
        $i1d = $script:Upd.IndexOf('$dm = Invoke-SIDataMovePreRoll')
        $i1d | Should -BeGreaterThan 0
        $i1d | Should -BeLessThan $script:Upd.IndexOf('$jobsRaw = @(Get-SIArmJobList')
        $i1d | Should -BeLessThan $script:Upd.IndexOf("Step '2. BUILD'")
        $hold = $script:Upd.Substring($i1d, 900)
        $hold | Should -Match ([regex]::Escape("Step = 'roll'; Code = [string]`$dm.Code"))
        $hold | Should -Match 'exit 1'
        $script:Upd | Should -Match ([regex]::Escape('if ($script:SIDataMoveOn -and -not $ImageOnly) {'))
    }
    It 'S3 (review 3.1.112): fail CLOSED -- a move that does not load, a job list that cannot be read, or a job the roll would change without its pointer HOLD (si-upd-0829) before the build' {
        $iLoad = $script:Upd.IndexOf('$script:SIDataMoveLoadError = $_.Exception.Message')
        $iLoad | Should -BeGreaterThan 0
        $script:Upd | Should -Not -Match ([regex]::Escape("if (-not (Test-Path -LiteralPath `$dataMoveLib)) { `$script:SIDataMoveLoadError =")) -Because 'a tree without the move (an older package, a test tree) is no load failure'
        $iLoadHold = $script:Upd.IndexOf('if ($script:SIDataMoveLoadError -and -not $ImageOnly) {')
        $iLoadHold | Should -BeGreaterThan 0
        $script:Upd.Substring($iLoadHold, 500) | Should -Match ([regex]::Escape("Stop-SIUpdateDataMoveHold -Code 'si-upd-0829'"))
        # one list: read once, a failure holds, the move gets that list
        $i1d = $script:Upd.IndexOf('$dm = Invoke-SIDataMovePreRoll')
        $blk = $script:Upd.Substring($script:Upd.IndexOf('$dmJobs = $null; $dmListError'), 900)
        $blk | Should -Match ([regex]::Escape("Stop-SIUpdateDataMoveHold -Code 'si-upd-0829'"))
        $script:Upd.Substring($i1d, 400) | Should -Match ([regex]::Escape('-JobList $dmJobs -EngineJobs $dmEngine'))
        $script:Upd | Should -Not -Match ([regex]::Escape('try { $dmEngine = @(& $dmSeams.ListJobs')) -Because 'a failed list never becomes an empty engine list'
        # the roll's own list: every job it changes carries the pointer, else hold -- before the build
        $iPtr = $script:Upd.IndexOf('$noPtr = @(foreach ($u in $toUpdate)')
        $iPtr | Should -BeGreaterThan $script:Upd.IndexOf('$jobsRaw = @(Get-SIArmJobList')
        $iPtr | Should -BeLessThan $script:Upd.IndexOf("Step '2. BUILD'")
        $script:Upd.Substring($iPtr, 500) | Should -Match ([regex]::Escape("Stop-SIUpdateDataMoveHold -Code 'si-upd-0829'"))
    }
    It 'S4 (review 3.1.112): after a clean move the settings are read AGAIN, so what the move imported applies in the same run' {
        $i1d = $script:Upd.IndexOf('$dm = Invoke-SIDataMovePreRoll')
        $iAgain = $script:Upd.IndexOf('Read-SIUpdateGlobals -Again')
        $iAgain | Should -BeGreaterThan $i1d
        $iAgain | Should -BeLessThan $script:Upd.IndexOf('$jobsRaw = @(Get-SIArmJobList')
        $fn = $script:Upd.Substring($script:Upd.IndexOf('function Read-SIUpdateGlobals'), 1200)
        $fn | Should -Match ([regex]::Escape('if ($Again) { $script:SIUpdateProSettings = $null; $script:SIUpdateProSettingsRaw = @{}'))
        $script:Upd.Substring($iAgain - 200, 700) | Should -Match ([regex]::Escape("Stop-SIUpdateDataMoveHold -Code 'si-upd-0829'")) -Because 'settings that cannot be read again hold the update, never old values'
    }
    It '#1853: the support query job gets no pointer (its own step writes its whole settings) and the update is never held for it' {
        Test-SIDataMoveOwnSettingsJob -Name 'caj-si-support-query' | Should -BeTrue
        Test-SIDataMoveOwnSettingsJob -Name 'caj-si-asset-profile-identity' | Should -BeFalse
        Test-SIDataMoveOwnSettingsJob -Name '' | Should -BeFalse
        $script:Upd | Should -Match ([regex]::Escape('-not (Test-SIDataMoveOwnSettingsJob -Name $u.Name) -and -not (Get-SIDataMoveCurrentPointer -Job $rj)'))
        $mv = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1'))
        $mv | Should -Match '(?s)foreach \(\$n in @\(\$EngineJobs\)\) \{.{0,120}if \(Test-SIDataMoveOwnSettingsJob -Name \$n\) \{ continue \}'
    }
    It 'S3: the pre-roll works on the caller''s one list (-JobList) and never reads the jobs a second time for the plan' {
        $arm = New-FakeArm (Get-Fixture 'pro-jobs') -ListThrows
        $r = Invoke-SIDataMovePreRoll -Seams $arm.Seams -Store $null -Catalog $script:Catalog -Root $script:SIRoot -Release '3.1.112' -JobList @() -Default $null
        $r.Hold | Should -BeFalse -Because 'an empty list from the caller and no database: nothing to move (the caller holds a list it could not read)'
        (Invoke-SIDataMovePreRoll -Seams $arm.Seams -Store $null -Catalog $script:Catalog -Root $script:SIRoot -Release '3.1.112').Code | Should -Be 'si-upd-0829' -Because 'without -Jobs it reads them itself, and the throw holds'
    }
    It '4c runs after the roll read back and the updater moved, before the steps after the roll; also with no new code' {
        $iStrip = $script:Upd.LastIndexOf('Invoke-SIUpdateDataMoveStrip -JobNames')
        $iStrip | Should -BeGreaterThan $script:Upd.LastIndexOf("Step '4. VERIFY'")
        $iStrip | Should -BeGreaterThan $script:Upd.LastIndexOf('Invoke-SIUpdateSelfMove')
        $iStrip | Should -BeLessThan $script:Upd.LastIndexOf('exit (Complete-SIUpdate)')
        $iSizing = $script:Upd.IndexOf("Info 'sizes: the code is current -- the SQL database")
        $iSizing | Should -BeGreaterThan 0
        $script:Upd.Substring($iSizing, 400) | Should -Match 'Invoke-SIUpdateDataMoveStrip'
    }
    It 'the release''s own libraries are loaded for the move (never the running updater''s older ones)' {
        $script:Upd | Should -Match ([regex]::Escape("'engine/pro-settings/SI-ProSettings.ps1'"))
        $script:Upd | Should -Match ([regex]::Escape("container/updater/_shared/SI-UpdaterDataMove.ps1"))
    }
    It 'the #986 job-env step is gone (the move took it over)' {
        $script:Upd | Should -Not -Match 'Invoke-SINightlyJobEnvCleanup'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-NightlySchedule.ps1')) | Should -Not -Match 'function Invoke-SINightlyJobEnvCleanup'
    }
    It 'the post-roll run sends the edition alert and strips the updater''s own values; the setup scripts move the local files' {
        $su = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\Start-SIUpdater.ps1'))
        $pr = $su.Substring($su.IndexOf('function Invoke-SIUpdaterPostRollRun'))
        $pr | Should -Match 'Invoke-SIUpdaterDataMovePostRoll'
        $su | Should -Match ([regex]::Escape("Add-SIUpdaterFailureIf 'post-roll' `$Text `$Code"))
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\_shared\SI-ScriptRun.ps1')) | Should -Match 'Invoke-SILocalSettingsMove -Script \$name'
    }
    It 'si-upd-0828 / 0829 / 0830 are in both catalogue copies, 0830 is a warning' {
        foreach ($f in 'data-model\errors.locked.json', 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json') {
            $codes = @((Get-Content -Raw (Join-Path $script:SIRoot $f) | ConvertFrom-Json) | ForEach-Object { $_.code })
            foreach ($c in 'si-upd-0828', 'si-upd-0829', 'si-upd-0830') { $codes | Should -Contain $c }
        }
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterTelemetry.ps1')) | Should -Match "'si-upd-0830'(, 'si-upd-\d{4}')*\); Steps"
    }
}

Describe 'L the operator''s own settings files (pure parts)' {
    It 'L1: the database is read from the file''s LITERALS, never by running it; without them the script stops with the command' {
        $root = Join-Path $TestDrive 'l1'; New-Item -ItemType Directory -Force (Join-Path $root 'config'), (Join-Path $root 'setup') | Out-Null
        Set-Content (Join-Path $root 'setup\Import-SIProSettings.ps1') '# fake'
        Set-Content (Join-Path $root 'config\SecurityInsight.custom.ps1') "`$global:SI_ProSqlServer = 'sql-x'`n`$global:SI_ProSqlDatabase = (Get-Date).ToString()`n`$global:SI_Ran = `$true"
        { Invoke-SILocalSettingsMove -Script 'Set-SILicense' -SIRoot $root } | Should -Throw '*Import-SIProSettings.ps1 -Server*'
        (Get-Variable -Name SI_Ran -Scope Global -ErrorAction SilentlyContinue) | Should -BeNullOrEmpty -Because 'the file is parsed, never run, to find its database'
    }
    It 'L2: the import runs once in its own process; exit 0 = moved, 2 = the script stops (values to review), Import-SIProSettings itself is never hooked' {
        $root = Join-Path $TestDrive 'l2'; New-Item -ItemType Directory -Force (Join-Path $root 'config'), (Join-Path $root 'setup') | Out-Null
        Set-Content (Join-Path $root 'setup\Import-SIProSettings.ps1') '# fake'
        Set-Content (Join-Path $root 'config\SecurityInsight.custom.ps1') "`$global:SI_ProSqlServer = 'sql-x'`n`$global:SI_ProSqlDatabase = 'db-x'`n`$global:SI_SPN_AppId = 'app-1'"
        $seen = New-Object System.Collections.Generic.List[object]
        Invoke-SILocalSettingsMove -Script 'Set-SILicense' -SIRoot $root -Run { param($Exe, $ArgList) $seen.Add(@($ArgList)); 0 } | Should -Be 'moved'
        @($seen[0]) | Should -Contain '-RetireFiles'; @($seen[0]) | Should -Contain 'sql-x'; @($seen[0]) | Should -Contain 'app-1'
        { Invoke-SILocalSettingsMove -Script 'Set-SILicense' -SIRoot $root -Run { param($Exe, $ArgList) 2 } } | Should -Throw '*Set-SIProSetting.ps1 -Name*'
        Invoke-SILocalSettingsMove -Script 'Import-SIProSettings' -SIRoot $root -Run { throw 'never' } | Should -Be 'skipped'
        Invoke-SILocalSettingsMove -Script 'Set-SIProSetting' -SIRoot $root -Run { throw 'never' } | Should -Be 'skipped' -Because 'the tool that resolves a listed value is never stopped'
        Invoke-SILocalSettingsMove -Script 'Set-SILicense' -SIRoot $root -WhatIfOn $true -Run { throw 'never' } | Should -Be 'plan'
        Invoke-SILocalSettingsMove -Script 'Set-SILicense' -SIRoot (Join-Path $TestDrive 'empty') -Run { throw 'never' } | Should -Be 'none'
    }
    It 'L3: a file retires only when nothing in it is left to review' {
        $root = Join-Path $TestDrive 'l3'; New-Item -ItemType Directory -Force (Join-Path $root 'config'), (Join-Path $root 'launcher\endpoint') | Out-Null
        Set-Content (Join-Path $root 'config\SecurityInsight.custom.ps1') '#'
        Set-Content (Join-Path $root 'launcher\endpoint\LauncherConfig.custom.ps1') '#'
        $plan = [pscustomobject]@{ Skipped = @([pscustomobject]@{ Name = 'X'; Path = 'launcher\endpoint\LauncherConfig.custom.ps1:4'; Reason = 'set by code at line 4' }) }
        $r = @(Get-SILocalRetireFiles -Plan $plan -SIRoot $root | ForEach-Object { $_.Rel })
        $r | Should -Be @('config\SecurityInsight.custom.ps1')
    }
}

Describe 'C 3.1.114 the Community copy: the move without the Pro parts (the Community update proof)' {
    BeforeAll {
        # The move as the Community release loads it (setup\Invoke-SIContainerUpdate.ps1 step 1d: the free files only -- the
        # Community zip carries no engine\asset-cmdb, solution.publish.json excludePaths), in its OWN process: this suite's own
        # session has the Pro part loaded. -Mode plan: the plan and the connector fill; -Mode move: the whole pre-roll on the test
        # SQL database -Db (SI_TEST_LOCALSQL / SI_TEST_SQL_AUTH), jobs in memory. Prints one JSON line.
        $script:CommunityChild = Join-Path $TestDrive 'community-move.ps1'
        Set-Content -LiteralPath $script:CommunityChild -Encoding utf8 -Value @'
param([string]$Root, [string]$Fixture, [string]$Mode = 'plan', [string]$Db = '')
$ErrorActionPreference = 'Stop'
foreach ($dl in 'engine/pro-settings/SI-Settings.ps1', 'engine/pro-settings/SI-V1Parity.ps1', 'engine/pro-settings/SI-ProSettings.ps1', 'engine/_shared/SI-InstallRing.ps1',
                'container/_shared/SI-ContainerConfig.ps1', 'engine/_shared/SI-InstallNames.ps1', 'engine/_shared/SI-ProParts.ps1', 'setup/_shared/SI-UpdateRest.ps1',
                'setup/_shared/SI-FastRoll.ps1', 'container/updater/_shared/SI-UpdaterDataMove.ps1') { . (Join-Path $Root $dl) }
$out = [ordered]@{ ProLoaded = [bool](Get-Command -Name Read-SIConnectorRows -ErrorAction SilentlyContinue) }
$jobs = @((Get-Content -Raw -LiteralPath $Fixture | ConvertFrom-Json).value)
$cat = @(Get-SISettingsCatalog -SIRoot $Root); $ret = @(Get-SISettingsRetiredNames -SIRoot $Root); $reads = Get-SIDataMoveTreeReads -Root $Root
if ($Mode -eq 'plan') {
    $p = New-SIDataMovePlan -Jobs $jobs -Rows @() -Catalog $cat -Retired $ret -Reads $reads
    $out.ConnectorNames = @($p.Connector.Keys).Count
    $noStore = [pscustomobject]@{ Name = 'none'; Invoke = { throw 'the store is not read for the connector here' } }
    $out.Rows = @(Invoke-SIDataMoveConnectorFill -Store $noStore -Values $p.Connector -Apply -ProDatabase $true -VulnJobs 1 | ForEach-Object { [ordered]@{ Same = [bool]$_.Same; As = [string]$_.AfterSource } })
} else {
    $server = $env:SI_TEST_LOCALSQL; $auth = $env:SI_TEST_SQL_AUTH
    $store = [pscustomobject]@{ Name = $Db; Invoke = {
        param($Sql, $Params, $M)
        $c = New-Object System.Data.SqlClient.SqlConnection ("Server=$server;Database=$Db;$auth;Connection Timeout=30;Pooling=false"); $c.Open()
        try {
            $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 300
            if ($Params) { foreach ($k in @($Params.Keys)) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $Params[$k]) { [DBNull]::Value } else { $Params[$k] })) } }
            if ($M -eq 'nonquery') { return [void]$cmd.ExecuteNonQuery() }
            $rd = $cmd.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
            do { while ($rd.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add([pscustomobject]$h) } } while ($rd.NextResult())
            $rd.Close(); , $rows.ToArray()
        } finally { $c.Dispose() } }.GetNewClosure() }
    $state = @{}; foreach ($j in $jobs) { $state[[string]$j.name] = $j }
    $seams = @{ ListJobs = { @($state.Values) }.GetNewClosure(); Sleep = { param($s) }; Log = { param($m) }; RgTag = { '' }
                PatchJob = { param($Name, $Body) $state[$Name].properties.template = ($Body | ConvertFrom-Json).properties.template; [pscustomobject]@{ Status = 200; Body = '' } }.GetNewClosure() }
    $eng = @($jobs | Where-Object { @($_.properties.template.containers | Where-Object { [string]$_.image -like '*/si-orchestrator*' }).Count } | ForEach-Object { [string]$_.name })
    $r = Invoke-SIDataMovePreRoll -Seams $seams -Store $store -Catalog $cat -Retired $ret -Root $Root -Release '3.1.114' -EngineJobs $eng `
             -Default ([pscustomobject]@{ Server = 'server'; Database = 'sqldb-si'; KeyVault = 'kv-si-example' }) -Reads $reads -Apply
    $out.Hold = [bool]$r.Hold; $out.Code = [string]$r.Code; $out.Text = [string]$r.Text
    $out.Differences = @($r.Differences | ForEach-Object { '{0} ({1}): {2}' -f $_.Name, $_.Scope, $_.Why })
}
$out | ConvertTo-Json -Depth 6 -Compress
'@
        # the test SQL database for the REAL case (the same schema the database cases below make; this Describe's own copy)
        function script:Invoke-SICommunitySql([string]$Database, [string]$Sql) {
            $c = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$Database;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"); $c.Open()
            try {
                $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 300
                $rd = $cmd.ExecuteReader(); $rows = New-Object System.Collections.Generic.List[object]
                do { while ($rd.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $rows.Add([pscustomobject]$h) } } while ($rd.NextResult())
                $rd.Close(); , $rows.ToArray()
            } finally { $c.Dispose() }
        }
        function script:New-SICommunityMoveDb {
            $db = 'sidmc' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $null = Invoke-SICommunitySql 'master' "CREATE DATABASE [$db]"
            foreach ($b in @(([IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql')) -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() })) { $null = Invoke-SICommunitySql $db $b }
            $db
        }
        function script:Get-SICommunityMoveCount([string]$Db, [string]$Sql) { [int](@(Invoke-SICommunitySql $Db $Sql)[0].N) }
        function script:Remove-SICommunityMoveDb([string]$Db) { try { $null = Invoke-SICommunitySql 'master' "ALTER DATABASE [$Db] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$Db];" } catch { } }
        function script:Invoke-CommunityMove([string]$Mode = 'plan', [string]$Db = '') {
            $fx = Join-Path $script:SIRoot 'tests\fixtures\data-move\guided-3111-community-jobs.json'
            $o = & pwsh -NoProfile -NonInteractive -File $script:CommunityChild -Root $script:SIRoot -Fixture $fx -Mode $Mode -Db $Db 2>&1
            $line = @($o | ForEach-Object { [string]$_ } | Where-Object { $_.TrimStart().StartsWith('{') }) | Select-Object -Last 1
            if (-not $line) { throw ('the Community move printed no result: ' + (@($o | ForEach-Object { [string]$_ }) -join ' | ')) }
            $line | ConvertFrom-Json
        }
    }
    It 'without the Pro connector code, the guided Community install''s close-loop values are recorded (ruled, Same) -- never a hold, never a failure' {
        $r = Invoke-CommunityMove -Mode plan
        $r.ProLoaded | Should -BeFalse -Because 'the Community copy carries no Pro part (cmdb.connector)'
        $r.ConnectorNames | Should -BeGreaterThan 0 -Because 'the guided Community install puts SI_VulnSync_* on its jobs'
        @($r.Rows).Count | Should -Be 1
        $r.Rows[0].Same | Should -BeTrue
        $r.Rows[0].As | Should -Be 'ruled: no close-loop in this edition'
    }
    It 'SOURCE SCAN: the move calls no function defined only under a Pro path (excludePaths) -- except the connector functions, each past the one guard' {
        $ex = @((Get-Content -Raw (Join-Path $script:SIRoot 'solution.publish.json') | ConvertFrom-Json).excludePaths | ForEach-Object { ([string]$_).Replace('\', '/').TrimEnd('/') })
        $isPro = { param($rel) foreach ($e in $ex) { if ($rel -eq $e -or $rel.StartsWith($e + '/')) { return $true } }; $false }
        $defs = @{}
        foreach ($f in @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' })) {
            $rel = $f.FullName.Substring($script:SIRoot.TrimEnd('\', '/').Length + 1).Replace('\', '/')
            if ($rel -match '^(tests|diagnostics)/') { continue }
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$null)
            foreach ($fd in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
                $n = $fd.Name -replace '^(script|global):', ''
                if (-not $defs.ContainsKey($n)) { $defs[$n] = New-Object System.Collections.Generic.List[string] }
                $defs[$n].Add($rel)
            }
        }
        $movePath = Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($movePath, [ref]$null, [ref]$null)
        $calls = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true))
        $proOnly = @($calls | Where-Object { $n = $_.GetCommandName(); $n -and $defs.ContainsKey($n) -and -not @($defs[$n] | Where-Object { -not (& $isPro $_) }).Count })
        $allowed = 'Read-SIConnectorRows', 'Test-SIConnectorRowIsVulnerability', 'Get-SIConnectorRowValue', 'ConvertTo-SIConnectorImportDefinition', 'Set-SIConnector'
        @($proOnly | ForEach-Object { $_.GetCommandName() } | Where-Object { $allowed -notcontains $_ } | Sort-Object -Unique) | Should -BeNullOrEmpty -Because 'a Pro-only function needs a guard the Community copy passes'
        # every allowed one sits in Invoke-SIDataMoveConnectorFill, AFTER its guard on Read-SIConnectorRows
        $fill = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIDataMoveConnectorFill' }, $true)
        $guard = $fill.Extent.Text.IndexOf("if (-not (Get-Command -Name Read-SIConnectorRows -ErrorAction SilentlyContinue)) { return")
        $guard | Should -BeGreaterThan 0
        foreach ($c in $proOnly) {
            $c.Extent.StartOffset | Should -BeGreaterThan ($fill.Extent.StartOffset + $guard) -Because "$($c.GetCommandName()) at line $($c.Extent.StartLineNumber) runs only past the guard"
            $c.Extent.EndOffset | Should -BeLessOrEqual $fill.Extent.EndOffset
        }
    }
    It 'REAL (TEST_SQL): the guided Community install moves WITHOUT the Pro part -- no hold, the close-loop recorded ruled' -Skip:(-not $script:HasSql) {
        $db = New-SICommunityMoveDb
        try {
            $r = Invoke-CommunityMove -Mode move -Db $db
            $r.ProLoaded | Should -BeFalse
            (@($r.Differences) -join "`n") | Should -BeNullOrEmpty
            $r.Hold | Should -BeFalse
            (Get-SICommunityMoveCount $db "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 1 AND Name = N'SI_VulnSync_* (vulnerability connector)' AND AfterSource = N'ruled: no close-loop in this edition'") | Should -Be 1
            (Get-SICommunityMoveCount $db "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 0") | Should -Be 0
        } finally { Remove-SICommunityMoveDb $db }
    }
}

Describe 'the move on the database (TEST_SQL)' -Skip:(-not $script:HasSql) {
    BeforeAll {
        function script:Split-Batches([string]$Text) { @(($Text -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() }) }
        function script:New-MoveDb {
            $db = 'sidm' + [guid]::NewGuid().ToString('N').Substring(0, 8)
            $master = "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
            $c = New-Object System.Data.SqlClient.SqlConnection $master; $c.Open()
            try { $cmd = $c.CreateCommand(); $cmd.CommandText = "CREATE DATABASE [$db]"; [void]$cmd.ExecuteNonQuery() } finally { $c.Dispose() }
            foreach ($b in (Split-Batches ([IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql'))))) { $null = Invoke-MoveDb $db $b }
            $db
        }
        function script:Invoke-MoveDb([string]$Db, [string]$Sql, $P = @{}) {
            $cs = "Server=$($env:SI_TEST_LOCALSQL);Database=$Db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false"
            $c = New-Object System.Data.SqlClient.SqlConnection $cs; $c.Open()
            try {
                $cmd = $c.CreateCommand(); $cmd.CommandText = $Sql; $cmd.CommandTimeout = 300
                if ($P) { foreach ($k in @($P.Keys)) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $P[$k]) { [DBNull]::Value } else { $P[$k] })) } }
                $rd = $cmd.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                do { while ($rd.Read()) { $h = [ordered]@{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add([pscustomobject]$h) } } while ($rd.NextResult())
                $rd.Close(); , $out.ToArray()
            } finally { $c.Dispose() }
        }
        function script:New-MoveStore([string]$Db) {
            # (the closure carries the database function itself: a closure does not see this file's functions)
            $d = $Db; $fn = ${function:Invoke-MoveDb}
            [pscustomobject]@{ Name = $d; Invoke = { param($Sql, $Params, $Mode) $r = & $fn $d $Sql $Params; if ($Mode -ne 'nonquery') { $r } }.GetNewClosure() }
        }
        function script:Count([string]$Db, [string]$Sql) { [int](@(Invoke-MoveDb $Db $Sql)[0].N) }
        # (3.1.115) the jobs of these cases run 3.1.111: a value whose name it does not know waits in the move's record (SIv3-DataMoveHeldRows)
        function script:Get-MoveWaiting([string]$Db, [string]$Name) { @((@(Invoke-MoveDb $Db "SELECT Value FROM cfg.InstallState WHERE Name = N'DataMove'")[0].Value | ConvertFrom-Json).heldRows | Where-Object { $_.n -eq $Name -and $_.s -eq 'solution' }) }
        $script:Dbs = New-Object System.Collections.Generic.List[string]
        $script:Run = { param($Db, $Arm, [switch]$NoApply, $Reads)
            if (-not $Reads) { $Reads = New-Reads }
            Invoke-SIDataMovePreRoll -Seams $Arm.Seams -Store (New-MoveStore $Db) -Catalog $script:Catalog -Retired $script:Retired -Root $script:SIRoot -Release '3.1.111' `
                -EngineJobs (& $script:EngineOf @($Arm.Jobs.Values)) -Default $script:Default -Reads $Reads -Apply:(-not $NoApply) }
    }
    AfterAll { foreach ($d in $script:Dbs) { try { $null = Invoke-MoveDb 'master' "ALTER DATABASE [$d] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$d];" } catch { } } }

    It 'T4 Pro, zero differences: imported with the import''s name, the jobs kept, the comparison kept, the pointer on every engine job and NOTHING else changed' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $null = Invoke-MoveDb $db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'Licence', N'{""status"":""Valid"",""sku"":""Pro-Enterprise"",""tenantOk"":true}', N't');"
        $arm = New-FakeArm (Get-Fixture 'pro-jobs')
        $before = @{}; foreach ($k in $arm.Jobs.Keys) { $before[$k] = Get-SIJobFingerprint -Job $arm.Jobs[$k] }
        $r = & $script:Run $db $arm
        $r.Hold | Should -BeFalse
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE UpdatedBy = N'data-move (import)'") | Should -BeGreaterThan 6
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'AI_MaxAttempts' AND Scope = N'solution' AND ValueJson = N'3'") | Should -Be 1
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SI_AssetLimit_Endpoint' AND Scope = N'engine:endpoint' AND ValueJson = N'500'") | Should -Be 1
        (Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveSnapshot") | Should -Be @($arm.Jobs.Keys).Count
        (Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 0") | Should -Be 0
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'Edition' AND Value = N'pro'") | Should -Be 1
        (@(Invoke-MoveDb $db "SELECT Value FROM cfg.InstallState WHERE Name = N'DataMove'")[0].Value | ConvertFrom-Json).state | Should -Be 'done' -Because 'S1 (review 3.1.112): done on a clean compare -- nothing is stripped in 3.1.112'
        foreach ($n in (& $script:EngineOf @($arm.Jobs.Values))) {
            $env = @($arm.Jobs[$n].properties.template.containers[0].env)
            @($env | Where-Object { $_.name -eq 'SI_SQL_SERVER' }).Count | Should -Be 1 -Because "$n gets the pointer"
            @($env | Where-Object { $_.name -like 'SI_CFG_*' }).Count | Should -Be @(Get-EnvNames ((Get-Fixture 'pro-jobs') | Where-Object { $_.name -eq $n }) | Where-Object { $_ -like 'SI_CFG_*' }).Count -Because 'SI_CFG_ stays until the roll read back'
            $changed = @(Compare-SIJobFingerprint -Before $before[$n] -After (Get-SIJobFingerprint -Job $arm.Jobs[$n]))
            $changed | Should -Be @('Env') -Because "only the env of $n changes before the build"
        }
        @($arm.Patches | Where-Object { $_.Name -in 'caj-si-updater', 'caj-si-image-update', 'caj-si-image-check' }).Count | Should -Be 0
    }
    It 'T2 / T3: an existing row is never changed; the env ring is recorded with the source move' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $null = Invoke-MoveDb $db "INSERT cfg.Setting (Name, Scope, ValueJson, UpdatedBy) VALUES (N'AI_MaxAttempts', N'solution', N'7', N'a person');"
        $rv0 = @(Invoke-MoveDb $db "SELECT CONVERT(BIGINT, RowVersion) AS V FROM cfg.Setting WHERE Name = N'AI_MaxAttempts'")[0].V
        $r = & $script:Run $db (New-FakeArm (Get-Fixture 'pro-jobs'))
        $row = @(Invoke-MoveDb $db "SELECT ValueJson, UpdatedBy, CONVERT(BIGINT, RowVersion) AS V FROM cfg.Setting WHERE Name = N'AI_MaxAttempts'")
        $row.Count | Should -Be 1; $row[0].ValueJson | Should -Be '7'; $row[0].UpdatedBy | Should -Be 'a person'; $row[0].V | Should -Be $rv0
        (Count $db "SELECT COUNT(*) AS N FROM cfg.ChangeLog WHERE Name = N'AI_MaxAttempts'") | Should -Be 0
        $r.Hold | Should -BeFalse -Because 'the stored row won over SI_CFG_ today as well: nothing changes'
        $ring = ConvertFrom-SIInstallRingJson ([string]@(Invoke-MoveDb $db "SELECT Value FROM cfg.InstallState WHERE Name = N'Ring'")[0].Value)
        $ring.Ring | Should -Be 2; $ring.Source | Should -Be 'move'
    }
    It 'T5: one difference holds -- si-upd-0828, no PATCH, no value in the text; after the fix the rerun goes on' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        # (fix 3.1.113: a job value that beat a stored row no longer holds -- F3113) a REAL conflict: the endpoint producer and its
        # worker ran with two different SI_ASSET_LIMIT values (a job-own value beats any row: no row can settle it)
        $jobs = Get-Fixture 'pro-jobs'
        Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-worker' })[0] 'SI_ASSET_LIMIT' '900'
        $arm = New-FakeArm $jobs
        $r = & $script:Run $db $arm
        $r.Hold | Should -BeTrue; $r.Code | Should -Be 'si-upd-0828'
        $r.Text | Should -Match 'SI_AssetLimit_Endpoint \(engine:endpoint\)'
        $r.Text | Should -Not -Match '500|900'
        $r.Text | Should -Match 'nothing for you to do'
        $arm.Patches.Count | Should -Be 0 -Because 'a hold changes no job'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE UpdatedBy = N'data-move (import)'") | Should -Be 0 -Because 'review 3.1.114 N2: a move that holds imports nothing -- the old jobs read exactly what they read'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'InstallNames'") | Should -Be 0 -Because '3.1.115: a move that holds writes no topology into the install record either'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 0 AND Name = N'SI_AssetLimit_Endpoint'") | Should -Be 1
        (@(Invoke-MoveDb $db "SELECT Value FROM cfg.InstallState WHERE Name = N'DataMove'")[0].Value | ConvertFrom-Json).state | Should -Be 'held'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'settings.data-move.import' AND Outcome = N'held'") | Should -Be 1
        # the fix (support): the worker gets its producer's value
        Set-JobEnv $arm.Jobs['caj-si-endpoint-worker'] 'SI_ASSET_LIMIT' '500'
        $r2 = & $script:Run $db $arm
        $r2.Hold | Should -BeFalse
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'InstallNames' AND JSON_VALUE(Value, '`$.topologyMovedRelease') IS NOT NULL") | Should -Be 1 -Because 'nothing holds: the topology comes in once'
        $arm.Patches.Count | Should -BeGreaterThan 0
    }
    It '3.1.115 review 2 B-N1: the pointer cannot be put on the jobs = held, and the topology is NOT recorded as moved; the next update records it' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $r = & $script:Run $db (New-FakeArm (Get-Fixture 'pro-jobs') -PatchStatus 409)
        $r.Hold | Should -BeTrue; $r.Code | Should -Be 'si-upd-0829'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'InstallNames' AND JSON_VALUE(Value, '`$.storageAccount') IS NOT NULL") | Should -Be 1 -Because 'the values were compared and written'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'InstallNames' AND JSON_VALUE(Value, '`$.topologyMovedRelease') IS NOT NULL") | Should -Be 0 -Because 'the update held: the next one compares the topology again'
        $r2 = & $script:Run $db (New-FakeArm (Get-Fixture 'pro-jobs'))
        $r2.Hold | Should -BeFalse
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'InstallNames' AND JSON_VALUE(Value, '`$.topologyMovedRelease') IS NOT NULL") | Should -Be 1
    }
    It 'T6 / T7 recorded: the edition only after a clean compare; the conflict alert is sent once by the post-roll run' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $null = Invoke-MoveDb $db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'Licence', N'{""status"":""Valid"",""sku"":""Pro"",""tenantOk"":true}', N't');"
        $arm = New-FakeArm (Get-Fixture 'pro-jobs'); $arm.Seams.RgTag = { 'community' }
        $r = & $script:Run $db $arm
        $r.Hold | Should -BeFalse
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'Edition' AND Value = N'pro'") | Should -Be 1
        (Count $db "SELECT COUNT(*) AS N FROM cfg.AuditEvent WHERE Action = N'install.edition.set' AND Reason LIKE N'%conflict%'") | Should -Be 1
        $sent = New-Object System.Collections.Generic.List[string]
        $send = { param($Text, $Code) $sent.Add($Code) }
        (Invoke-SIDataMoveEditionAlert -Store (New-MoveStore $db) -Send $send) | Should -BeTrue
        (Invoke-SIDataMoveEditionAlert -Store (New-MoveStore $db) -Send $send) | Should -BeFalse
        @($sent) | Should -Be @('si-upd-0830')
    }
    It 'Community: consent to one install-wide row, the ring 3 recorded, community recorded from the jobs, no difference' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $arm = New-FakeArm (Get-Fixture 'community-jobs')
        $r = & $script:Run $db $arm
        $r.Hold | Should -BeFalse
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SI_Invardia_Connect'") | Should -Be 0
        (@(Get-MoveWaiting $db 'SI_Invardia_Connect') | ForEach-Object { $_.v }) | Should -Be 'true'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'Edition' AND Value = N'community'") | Should -Be 1
        (ConvertFrom-SIInstallRingJson ([string]@(Invoke-MoveDb $db "SELECT Value FROM cfg.InstallState WHERE Name = N'Ring'")[0].Value)).Ring | Should -Be 3
    }
    It 'T8 on the database: no secret string in any row the move wrote' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $null = & $script:Run $db (New-FakeArm (Get-Fixture 'pro-jobs'))
        foreach ($q in "SELECT EnvJson AS T FROM cfg.DataMoveSnapshot", "SELECT CONCAT(BeforeJson, AfterJson) AS T FROM cfg.DataMoveResult", "SELECT CONCAT(ValueJson, KeyVaultSecretName) AS T FROM cfg.Setting", "SELECT CONCAT(OldValue, NewValue) AS T FROM cfg.ChangeLog", "SELECT CONCAT(BeforeJson, AfterJson) AS T FROM cfg.AuditEvent") {
            foreach ($row in @(Invoke-MoveDb $db $q)) { [string]$row.T | Should -Not -Match 'PlainSecretValue|eyJhbGci' }
        }
    }
    It 'T11: a second run writes no setting, no change-log row and sends no PATCH' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $arm = New-FakeArm (Get-Fixture 'pro-jobs')
        $null = & $script:Run $db $arm
        $s1 = Count $db "SELECT COUNT(*) AS N FROM cfg.Setting"; $c1 = Count $db "SELECT COUNT(*) AS N FROM cfg.ChangeLog"; $p1 = $arm.Patches.Count
        $r2 = & $script:Run $db $arm
        $r2.Hold | Should -BeFalse
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting") | Should -Be $s1
        (Count $db "SELECT COUNT(*) AS N FROM cfg.ChangeLog") | Should -Be $c1
        $arm.Patches.Count | Should -Be $p1
    }
    It 'T12: the jobs cannot be read / the database cannot be reached / a pointer PATCH is refused = si-upd-0829, nothing more changed' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        (& $script:Run $db (New-FakeArm (Get-Fixture 'pro-jobs') -ListThrows)).Code | Should -Be 'si-upd-0829'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting") | Should -Be 0
        (Invoke-SIDataMovePreRoll -Seams (New-FakeArm (Get-Fixture 'pro-jobs')).Seams -Store $null -Catalog $script:Catalog -Root $script:SIRoot -Release '3.1.111' -Apply).Code | Should -Be 'si-upd-0829'
        $r = & $script:Run $db (New-FakeArm (Get-Fixture 'pro-jobs') -PatchStatus 400)
        $r.Hold | Should -BeTrue; $r.Code | Should -Be 'si-upd-0829'; $r.Text | Should -Match 'pointer'
    }
    It 'T10: the LATER release''s strip (switched OFF in 3.1.112, called directly here) -- only jobs on the release lose SI_CFG_* and the moved values; an old-image job keeps them' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $arm = New-FakeArm (Get-Fixture 'pro-jobs')
        $null = & $script:Run $db $arm
        $eng = & $script:EngineOf @($arm.Jobs.Values)
        foreach ($n in $eng) { if ($n -ne 'caj-si-identity') { $arm.Jobs[$n].tags.'invardia-code-version' = '3.1.111' } }
        $s = Invoke-SIDataMoveStrip -Seams $arm.Seams -Store (New-MoveStore $db) -Root $script:SIRoot -Release '3.1.111' -JobNames $eng -Reads (New-Reads) -Apply -MarkDone
        (@($s.Failed) -join '; ') | Should -BeNullOrEmpty -Because 'every job on this release reads back without its moved values'
        $p = $arm.Jobs['caj-si-endpoint-producer'].properties.template.containers[0].env
        @($p | Where-Object { $_.name -like 'SI_CFG_*' -or $_.name -eq 'SI_ASSET_LIMIT' }).Count | Should -Be 0
        foreach ($k in 'SI_ENGINE', 'SI_ROLE', 'SI_STORAGE_ACCOUNT', 'SI_UAMI_CLIENTID', 'OPENAI_APIKEY', 'SI_SQL_SERVER', 'SI_SQL_DATABASE', 'SI_KEY_VAULT') { @($p | Where-Object { $_.name -eq $k }).Count | Should -Be 1 -Because "$k is not a moved setting" }
        @($arm.Jobs['caj-si-identity'].properties.template.containers[0].env | Where-Object { $_.name -like 'SI_CFG_*' }).Count | Should -BeGreaterThan 0 -Because 'a job still on the old image keeps what it reads'
        $arm.Jobs['caj-si-identity'].tags.'invardia-code-version' = '3.1.111'
        $null = Invoke-SIDataMoveStrip -Seams $arm.Seams -Store (New-MoveStore $db) -Root $script:SIRoot -Release '3.1.111' -JobNames $eng -Reads (New-Reads) -Apply -MarkDone
    }
    It 'EXPAND FIRST (Invardia 2026-12-23): after the move AND the post-roll run every job still carries its SI_CFG_* and its moved values; a 3.1.111-shaped job still finds its database' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $arm = New-FakeArm (Get-Fixture 'guided-3111-community-jobs')
        $before = @{}; foreach ($k in $arm.Jobs.Keys) { $before[$k] = @(Get-EnvNames $arm.Jobs[$k]) }
        $r = & $script:Run $db $arm -Reads $script:TreeReads
        $r.Hold | Should -BeFalse
        foreach ($k in $arm.Jobs.Keys) { $arm.Jobs[$k].tags.'invardia-code-version' = '3.1.112' }
        $pr = Invoke-SIDataMovePostRoll -Seams $arm.Seams -Store (New-MoveStore $db) -Root $script:SIRoot -Release '3.1.112' -UpdaterJob 'caj-si-updater'
        $pr.Strip | Should -BeNullOrEmpty -Because 'the strip is switched off in 3.1.112'
        foreach ($k in $arm.Jobs.Keys) {
            $now = @(Get-EnvNames $arm.Jobs[$k])
            foreach ($n in $before[$k]) { $now | Should -Contain $n -Because "$k keeps $n (unread) for a rollback to 3.1.111" }
        }
        @($arm.Patches | Where-Object { $_.Name -eq 'caj-si-updater' }).Count | Should -Be 0 -Because 'the updater job keeps its old values too'
        # what a 3.1.111 engine reads: its SI_CFG_SI_ProSqlServer / _SI_ProSqlDatabase, unchanged (the pointer is only ADDED)
        $old = @((Get-Fixture 'guided-3111-community-jobs') | Where-Object { $_.name -eq 'caj-si-endpoint-worker' })[0].properties.template.containers[0].env
        $new = $arm.Jobs['caj-si-endpoint-worker'].properties.template.containers[0].env
        foreach ($n in 'SI_CFG_SI_ProSqlServer', 'SI_CFG_SI_ProSqlDatabase', 'SI_CFG_SI_KeyVaultName') {
            @($new | Where-Object { $_.name -eq $n })[0].value | Should -Be @($old | Where-Object { $_.name -eq $n })[0].value -Because "a rolled-back 3.1.111 job reads $n"
        }
        @($new | Where-Object { $_.name -eq 'SI_SQL_SERVER' }).Count | Should -Be 1
        # the switch, and the update script's step 4c gated on it
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'container\updater\_shared\SI-UpdaterDataMove.ps1')) | Should -Match ([regex]::Escape('$script:SIDataMoveStripOn = $false'))
        $u = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'setup\Invoke-SIContainerUpdate.ps1'))
        $w = $u.Substring($u.IndexOf('function Invoke-SIUpdateDataMoveStrip'), 900)
        $w | Should -Match ([regex]::Escape('if (-not $script:SIDataMoveStripOn) { return }'))
    }
    It 'S2 (review 3.1.112): a move that is done never imports again -- a ring and a switch changed since stay; the second update is not held' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $arm = New-FakeArm (Get-Fixture 'pro-jobs')
        $r1 = & $script:Run $db $arm
        $r1.Hold | Should -BeFalse
        (@(Invoke-MoveDb $db "SELECT Value FROM cfg.InstallState WHERE Name = N'DataMove'")[0].Value | ConvertFrom-Json).state | Should -Be 'done'
        $snaps = Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveSnapshot"
        # since then: the admin moves the ring from 2 to 1 and switches the image clean-up on (the job still says 2 and off)
        $null = Invoke-SIRecordInstallRing -Store (New-MoveStore $db) -Ring 1 -RingSource parameter -SetBy 'admin'
        $null = Invoke-MoveDb $db "EXEC cfg.SettingSet @Name = N'SI_Updater_ImagePrune', @Scope = N'solution', @ValueJson = N'true', @ChangedBy = N'admin';"
        $r2 = Invoke-SIDataMovePreRoll -Seams $arm.Seams -Store (New-MoveStore $db) -Catalog $script:Catalog -Retired $script:Retired -Root $script:SIRoot -Release '3.1.112' `
                  -EngineJobs (& $script:EngineOf @($arm.Jobs.Values)) -Default $script:Default -Reads (New-Reads) -Apply
        $r2.Hold | Should -BeFalse
        (ConvertFrom-SIInstallRingJson ([string]@(Invoke-MoveDb $db "SELECT Value FROM cfg.InstallState WHERE Name = N'Ring'")[0].Value)).Ring | Should -Be 1 -Because 'the stale job ring is never recorded again'
        $w = @(Get-MoveWaiting $db 'SI_Updater_ImagePrune'); $w.Count | Should -Be 1; $w[0].v | Should -Be 'true'; $w[0].by | Should -Be 'admin'; $w[0].p | Should -Be 1
        (Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveSnapshot") | Should -Be $snaps -Because 'no second import: no second snapshot'
    }
    It 'a HELD move never strips anything' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $jobs = Get-Fixture 'pro-jobs'
        Set-JobEnv @($jobs | Where-Object { $_.name -eq 'caj-si-endpoint-worker' })[0] 'SI_ASSET_LIMIT' '900'
        $arm = New-FakeArm $jobs
        $held = & $script:Run $db $arm
        $held.Hold | Should -BeTrue
        foreach ($n in $arm.Jobs.Keys) { $arm.Jobs[$n].tags.'invardia-code-version' = '3.1.111' }
        $s = Invoke-SIDataMoveStrip -Seams $arm.Seams -Store (New-MoveStore $db) -Root $script:SIRoot -Release '3.1.111' -JobNames @($arm.Jobs.Keys) -Reads (New-Reads) -Apply -MarkDone
        $s.Changed | Should -Be 0; $arm.Patches.Count | Should -Be 0
    }
    It 'B1 + B2 REAL: a Community guided install by the 3.1.111 writers, Connect = yes, the real code scan -- rolls; consent kept; the six names neither hold nor get lost' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $arm = New-FakeArm (Get-Fixture 'guided-3111-community-jobs')
        $r = & $script:Run $db $arm -Reads $script:TreeReads
        (@($r.Differences | ForEach-Object { '{0} ({1}): {2}' -f $_.Name, $_.Scope, $_.Why }) -join "`n") | Should -BeNullOrEmpty
        $r.Hold | Should -BeFalse
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SI_Invardia_Connect'") | Should -Be 0
        (@(Get-MoveWaiting $db 'SI_Invardia_Connect') | ForEach-Object { $_.v }) | Should -Be 'true'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'Edition' AND Value = N'community'") | Should -Be 1
        $rec = @(Invoke-MoveDb $db "SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames'")[0].Value | ConvertFrom-Json
        $rec.ledgerSqlServer | Should -Be 'server.database.windows.net'; $rec.ledgerDatabase | Should -Be 'sqldb-si-identity'
        $rec.managementAppId | Should -Be '00000000-0000-0000-0000-00000000aa04'
        $c = @(Invoke-MoveDb $db "SELECT Kind, Mode, CONVERT(int, AllowCreate) AS AllowCreate, CONVERT(int, AllowClose) AS AllowClose, CONVERT(int, Enabled) AS Enabled, SettingsJson FROM cfg.Connector WHERE Name = N'vulnerability-sql'")
        $c.Count | Should -Be 1
        ($c[0].SettingsJson | ConvertFrom-Json).database | Should -Be 'sqldb-si-pro'
        # B004 fix: exactly as 3.1.111 ran it (its database, SI_VulnSync_Run = apply): apply, create and close never armed
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Connector WHERE Name = N'vulnerability-sql' AND Mode = N'apply' AND AllowCreate = 0 AND AllowClose = 0 AND Enabled = 1") | Should -Be 1
        (Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 1 AND Name = N'SI_VulnSync_* (vulnerability connector)' AND BeforeJson LIKE N'%apply, create off, close off%'") | Should -Be 1
        (Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 0") | Should -Be 0
        (Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Name = N'(effective) connected to Invardia' AND BeforeJson = N'true' AND AfterJson = N'true'") | Should -Be 1
        # what the engines read after the move: the wiring as their globals (the settings layer's seam)
        foreach ($g in 'SI_LedgerSqlServer', 'SI_LedgerDatabase', 'SI_Management_AppId', 'SI_VulnSync_SqlServer', 'SI_VulnSync_SqlDatabase') { Remove-Variable -Name $g -Scope Global -ErrorAction SilentlyContinue }
        try {
            $set = @(Set-SIInstallWiringGlobals -Store (New-MoveStore $db))
            $global:SI_LedgerDatabase | Should -Be 'sqldb-si-identity'; $global:SI_VulnSync_SqlDatabase | Should -Be 'sqldb-si-pro'; $global:SI_Management_AppId | Should -Not -BeNullOrEmpty
            $set.Count | Should -Be 5
        } finally { foreach ($g in 'SI_LedgerSqlServer', 'SI_LedgerDatabase', 'SI_Management_AppId', 'SI_VulnSync_SqlServer', 'SI_VulnSync_SqlDatabase') { Remove-Variable -Name $g -Scope Global -ErrorAction SilentlyContinue } }
    }
    It 'B2 fix REAL (B004): a plan-only install stays plan-only; an install that never synced gets no connector -- both roll' {
        foreach ($case in @(@{ Name = 'SI_CFG_SI_VulnSync_Run'; Value = 'plan'; Rows = 1 }, @{ Name = 'SI_CFG_SI_VulnSync_Target'; Value = 'None'; Rows = 0 })) {
            $db = New-MoveDb; $script:Dbs.Add($db)
            $jobs = Get-Fixture 'guided-3111-community-jobs'
            foreach ($j in $jobs) { foreach ($e in @($j.properties.template.containers[0].env)) { if ([string]$e.name -eq $case.Name) { $e.value = $case.Value } } }
            $r = & $script:Run $db (New-FakeArm $jobs) -Reads $script:TreeReads
            (@($r.Differences | ForEach-Object { '{0} ({1}): {2}' -f $_.Name, $_.Scope, $_.Why }) -join "`n") | Should -BeNullOrEmpty -Because $case.Name
            $r.Hold | Should -BeFalse
            # (Count: Invoke-MoveDb returns its rows as ONE array item, so @(...).Count is 1 even for no row)
            (Count $db "SELECT COUNT(*) AS N FROM cfg.Connector WHERE LOWER(Direction) = N'vulnerability'") | Should -Be $case.Rows -Because $case.Name
            if ($case.Rows) { (Count $db "SELECT COUNT(*) AS N FROM cfg.Connector WHERE Name = N'vulnerability-sql' AND Mode = N'whatif' AND AllowCreate = 0 AND AllowClose = 0 AND Enabled = 1") | Should -Be 1 }
        }
    }
    It 'B2 REAL: the internal install''s real shapes (Pro) roll with the real code scan' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $null = Invoke-MoveDb $db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'Licence', N'{""status"":""Valid"",""sku"":""Pro-Enterprise"",""tenantOk"":true}', N't');"
        $arm = New-FakeArm (Get-Fixture 'internal-3111-jobs')
        $r = & $script:Run $db $arm -Reads $script:TreeReads
        (@($r.Differences | ForEach-Object { '{0} ({1}): {2}' -f $_.Name, $_.Scope, $_.Why }) -join "`n") | Should -BeNullOrEmpty
        $r.Hold | Should -BeFalse
        (Count $db "SELECT COUNT(*) AS N FROM cfg.InstallState WHERE Name = N'InstallNames' AND JSON_VALUE(Value, '`$.ledgerDatabase') = N'sqldb-si-identity'") | Should -Be 1
    }
    It 'F3113 REAL: the internal shape with the Detailed scale-out worker and the #830 row rolls -- no hold, the effective values unchanged, the customer''s rows untouched' {
        foreach ($with830 in $true, $false) {
            $db = New-MoveDb; $script:Dbs.Add($db)
            $null = Invoke-MoveDb $db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'Licence', N'{""status"":""Valid"",""sku"":""Pro-Enterprise"",""tenantOk"":true}', N't');"
            if ($with830) { $null = Invoke-MoveDb $db "INSERT cfg.Setting (Name, Scope, ValueJson, UpdatedBy) VALUES (N'SendToLogAnalytics', N'solution', N'false', N'SecurityInsight update');" }
            $arm = New-FakeArm (Get-InternalWithWorker)
            $r = & $script:Run $db $arm -Reads $script:TreeReads
            (@($r.Differences | ForEach-Object { '{0} ({1}): {2}' -f $_.Name, $_.Scope, $_.Why }) -join "`n") | Should -BeNullOrEmpty -Because "the #830 row: $with830"
            $r.Hold | Should -BeFalse
            (Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 0") | Should -Be 0
            (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'BuildSummaryByAI' AND Scope = N'engine:risk-analysis' AND ValueJson = N'false'") | Should -Be 1 -Because 'the producers ran with the AI summary off'
            (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'BuildSummaryByAI' AND ValueJson = N'true'") | Should -Be 0 -Because 'the worker''s value is never imported'
            if ($with830) {
                @(Invoke-MoveDb $db "SELECT ValueJson, UpdatedBy FROM cfg.Setting WHERE Name = N'SendToLogAnalytics'")[0] | ForEach-Object { $_.ValueJson | Should -Be 'false'; $_.UpdatedBy | Should -Be 'SecurityInsight update' }
                (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SendToLogAnalytics'") | Should -Be 1 -Because 'every job ran with the stored row: nothing to import'
            } else {
                (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SendToLogAnalytics' AND Scope = N'engine:risk-analysis' AND ValueJson = N'true'") | Should -Be 1
            }
            (@(Invoke-MoveDb $db "SELECT Value FROM cfg.InstallState WHERE Name = N'DataMove'")[0].Value | ConvertFrom-Json).state | Should -Be 'done'
        }
    }
    It 'F3113 REAL: a job value that beat a stored SOLUTION row gets an engine row (recorded ruled, Same = 1) and the update goes on; one that beat a row at its own scope HOLDS (review 3.1.114 B1)' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $null = Invoke-MoveDb $db "INSERT cfg.Setting (Name, Scope, ValueJson, UpdatedBy) VALUES (N'SI_AssetLimit_Identity', N'solution', N'7', N'a person');"
        $jobs = Get-Fixture 'pro-jobs'
        foreach ($j in @($jobs | Where-Object { $_.name -eq 'caj-si-identity' })) { Set-JobEnv $j 'SI_ASSET_LIMIT' '250' }
        $r = & $script:Run $db (New-FakeArm $jobs)
        (@($r.Differences | ForEach-Object { '{0} ({1}): {2}' -f $_.Name, $_.Scope, $_.Why }) -join "`n") | Should -BeNullOrEmpty
        $r.Hold | Should -BeFalse
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SI_AssetLimit_Identity' AND Scope = N'engine:identity' AND ValueJson = N'250'") | Should -Be 1 -Because 'an engine row keeps the job value over the solution row'
        (Count $db "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SI_AssetLimit_Identity' AND Scope = N'solution' AND ValueJson = N'7'") | Should -Be 1
        (Count $db "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 1 AND Name = N'SI_AssetLimit_Identity' AND AfterSource = N'ruled: engine row keeps the job value'") | Should -Be 1
        # the same scope: a deliberate override -- held, the row never changed, nothing rolled
        $db2 = New-MoveDb; $script:Dbs.Add($db2)
        $null = Invoke-MoveDb $db2 "INSERT cfg.Setting (Name, Scope, ValueJson, UpdatedBy) VALUES (N'SI_AssetLimit_Endpoint', N'engine:endpoint', N'100', N'a person');"
        $arm2 = New-FakeArm (Get-Fixture 'pro-jobs')
        $r2 = & $script:Run $db2 $arm2
        $r2.Hold | Should -BeTrue; $r2.Code | Should -Be 'si-upd-0828'
        $arm2.Patches.Count | Should -Be 0
        (Count $db2 "SELECT COUNT(*) AS N FROM cfg.DataMoveResult WHERE Same = 0 AND Name = N'SI_AssetLimit_Endpoint'") | Should -Be 1
        (Count $db2 "SELECT COUNT(*) AS N FROM cfg.Setting WHERE Name = N'SI_AssetLimit_Endpoint' AND Scope = N'engine:endpoint' AND ValueJson = N'100' AND UpdatedBy = N'a person'") | Should -Be 1 -Because 'the row is never changed'
    }
    It 'B2: an install record that already names ANOTHER ledger database holds -- the record is never changed, the text sends nobody to the Settings page' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $null = Invoke-MoveDb $db "INSERT cfg.InstallState (Name, Value, UpdatedBy) VALUES (N'InstallNames', N'{""ledgerDatabase"":""sqldb-other""}', N'setup');"
        $r = & $script:Run $db (New-FakeArm (Get-Fixture 'guided-3111-community-jobs')) -Reads $script:TreeReads
        $r.Hold | Should -BeTrue; $r.Code | Should -Be 'si-upd-0828'
        $r.Text | Should -Match 'SI_LedgerDatabase \(install\)'
        $r.Text | Should -Not -Match 'Settings page'
        $r.Text | Should -Not -Match 'sqldb-other|sqldb-si-identity'
        (@(Invoke-MoveDb $db "SELECT Value FROM cfg.InstallState WHERE Name = N'InstallNames'")[0].Value | ConvertFrom-Json).ledgerDatabase | Should -Be 'sqldb-other'
    }
    It 'L code-set values: the same value as the database = a note (the file may retire); another value stays to review' {
        $db = New-MoveDb; $script:Dbs.Add($db)
        $null = Invoke-MoveDb $db "INSERT cfg.Setting (Name, Scope, ValueJson, UpdatedBy) VALUES (N'AI_MaxAttempts', N'solution', N'4', N'x');"
        $root = Join-Path $TestDrive 'lc'; New-Item -ItemType Directory -Force (Join-Path $root 'config') | Out-Null
        Set-Content (Join-Path $root 'config\SecurityInsight.custom.ps1') '#'
        $plan = [pscustomobject]@{ Rows = @(); Skipped = @(
            [pscustomobject]@{ Name = 'AI_MaxAttempts'; Scope = 'solution'; Path = 'config\SecurityInsight.custom.ps1'; Line = 3; Reason = 'set by code at line 3' },
            [pscustomobject]@{ Name = 'CsaAttributeSet'; Scope = 'solution'; Path = 'config\SecurityInsight.custom.ps1'; Line = 5; Reason = 'set by code at line 5' }) }
        $lines = Set-SILocalCodeSettingInfo -Plan $plan -Store (New-MoveStore $db) -Catalog $script:Catalog -SIRoot $root -Evaluate { param($Path, $Names) @{ AI_MaxAttempts = 4; CsaAttributeSet = 'Other' } }
        @($plan.Skipped | ForEach-Object { $_.Name }) | Should -Be @('CsaAttributeSet')
        @($plan.Info | ForEach-Object { $_.Name }) | Should -Contain 'AI_MaxAttempts'
        @(Get-SILocalRetireFiles -Plan $plan -SIRoot $root).Count | Should -Be 0 -Because 'one value set by code still differs'
        ($lines -join "`n") | Should -Match 'differs CsaAttributeSet'
    }
}
