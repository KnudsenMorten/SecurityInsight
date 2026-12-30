# TEST-NEEDS: none
#Requires -Version 5.1
<#
    EVIDENCE OF ACTIVITY WINS; UNKNOWN IS NOT A FINDING (owner 2026-12-07).

    Measured at an install: the inactivity report listed most active users as "inactive for 180+ days - no data source for
    the last sign-in", people who sign in every day among them -- a synchronised account's last sign-in is decided only by
    Active Directory (field catalog byOrigin.synced.decidedBy), and the Azure jobs never reach a domain controller, so it
    was UNKNOWN for every synchronised and every Exposure-Graph-only account, and #690 (27) listed unknown.

    What these keep true:
      1. a sign-in ANY connected source saw (si_last_sign_in -- Entra, Defender for Identity, Active Directory -- or
         Defender for Identity's on-premises logon si_onprem_last_logon) inside the report's window proves the account
         active, decided or not
      2. an undecided last sign-in with no sign-in inside the window is UNKNOWN: not listed by the inactivity reports
         (users 180 days, guests 90 days), COUNTED once by the CI build (one run-log line)
      3. #546 stays: an OLD date on an undecided account is no proof of staleness (not listed); a decided cloud-only
         account 200 days old IS listed
      4. break-glass keeps its own rule: recent evidence counts (RecentUnexpectedUsage), no evidence = NoSignInDataSource
      5. the KQL of all six reports carries the same rule (both copies of each report), the asset block carries
         si_onprem_last_logon, and the CI build calls the count (wiring asserted on its own)
      6. nothing new is collected or queried: the count is pure (no query, no read)
    The KQL rule is mirrored by Get-SICiSignInDays (the count uses it); the KQL text is asserted line by line. Offline.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\data-model\SI-DataModelTemplates.ps1')
    . (Join-Path $script:SIRoot 'engine\data-model\SI-CiEnrich.ps1')
    . (Join-Path $script:SIRoot 'engine\data-model\SI-CiBuild.ps1')
    . (Join-Path $script:SIRoot 'engine\data-model\SI-RiskFactorCatalog.ps1')
    . (Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-CiKql.ps1')
    $script:Model = Get-SIDataModel
    $script:Cat = $script:Model['field-catalog']
    $script:Now = [datetime]::SpecifyKind([datetime]'2026-12-07T03:00:00', [DateTimeKind]::Utc)
    $script:Yaml = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'risk-analysis-detection\RiskAnalysis_Queries_Locked.yaml'))

    function script:Rec([string]$Provider, [string]$Type, [hashtable]$Fields) {
        $o = [ordered]@{ si_class = 'identity'; si_provider = $Provider; si_record_type = $Type; si_record_key = ('{0}:{1}' -f $Provider, [guid]::NewGuid().ToString('N'))
            si_source_last_seen = $script:Now.AddHours(-2); si_collection_time = $script:Now.AddHours(-1) }
        foreach ($k in $Fields.Keys) { $o[$k] = $Fields[$k] }
        [pscustomobject]$o
    }
    function script:Build([object[]]$Records) { New-SICiDocument -CiId 'ci-signin' -Records $Records -Catalog $script:Cat -FeedLatest @{} -Now $script:Now }
    # the reports' list filter, applied to the mirrored LastSignInDays (KQL: where LastSignInDays > W or (LastSignInDays == -1 and CreatedDays > W))
    function script:Listed($Ci, [int]$Window) {
        $d = Get-SICiSignInDays -Ci $Ci -WindowDays $Window -Now $script:Now
        if ($null -eq $d) { return $false }
        if ($d -gt $Window) { return $true }
        $c = ConvertTo-SIUtcOrNull (Get-SIItemValue $Ci 'si_created')
        return ($d -eq -1 -and $null -ne $c -and ($script:Now - $c).TotalDays -gt $Window)
    }
    function script:ReportText([string]$Name) {
        $m = [regex]::Match($script:Yaml, '(?ms)^    - ReportName: ' + [regex]::Escape($Name) + '\s*$.*?(?=^    - ReportName: |\z)')
        $m.Value
    }
    $script:Recent = $script:Now.AddDays(-1)
    $script:Old = $script:Now.AddDays(-400)
}

Describe 'evidence of activity wins (the rule, on CIs the CI build makes)' {
    It 'a SYNCED account (no AD record) with a recent Entra sign-in: unknown to the CI, yet NOT listed and NOT counted' {
        $ci = Build @((Rec 'entra' 'user' @{ si_identity_type = 'user'; si_onprem_synced = $true; si_account_enabled = $true; si_last_sign_in = $script:Recent }))
        @($ci['si_unknown_fields']) | Should -Contain 'si_last_sign_in' -Because 'only Active Directory decides a synchronised account''s sign-in (#546)'
        $ci['si_last_sign_in'] | Should -Not -BeNullOrEmpty -Because 'the value from the origin''s authority is still on the CI'
        Get-SICiSignInDays -Ci $ci -WindowDays 180 -Now $script:Now | Should -Be 1
        Listed $ci 180 | Should -BeFalse
        (Add-SICiUnknownSignInCount -Counts @{} -Cis @($ci) -Now $script:Now).Count | Should -Be 0
    }
    It 'a SYNCED account with an old Entra date but a recent on-premises logon (Defender for Identity): NOT listed' {
        $ci = Build @(
            (Rec 'entra' 'user' @{ si_identity_type = 'user'; si_onprem_synced = $true; si_account_enabled = $true; si_last_sign_in = $script:Old }),
            (Rec 'mdi' 'user' @{ si_identity_type = 'user'; si_onprem_last_logon = $script:Recent }))
        $ci['si_onprem_last_logon'] | Should -Not -BeNullOrEmpty
        Get-SICiSignInDays -Ci $ci -WindowDays 180 -Now $script:Now | Should -Be 1
        Listed $ci 180 | Should -BeFalse
    }
    It 'an ORIGIN-LESS account (Exposure Graph record only) with no evidence: NOT listed, COUNTED' {
        $ci = Build @((Rec 'eg' 'user' @{ si_identity_type = 'user'; si_account_enabled = $true }))
        [string]$ci['si_identity_origin'] | Should -BeNullOrEmpty
        @($ci['si_unknown_fields']) | Should -Contain 'si_last_sign_in'
        Get-SICiSignInDays -Ci $ci -WindowDays 180 -Now $script:Now | Should -BeNullOrEmpty
        Listed $ci 180 | Should -BeFalse
        $counts = Add-SICiUnknownSignInCount -Counts @{} -Cis @($ci) -Now $script:Now
        $counts['user'] | Should -Be 1
        $line = Format-SICiUnknownSignInLine -Counts $counts
        $line | Should -Match 'last sign-in unknown for 1 account\(s\) in this build' -Because 'an incremental build counts only the CIs it evaluated'
        $line | Should -Match 'NOT listed as inactive'
    }
    It 'a SYNCED account with an OLD Entra date and no on-premises evidence: stays unknown -- not listed, counted (#546)' {
        $ci = Build @((Rec 'entra' 'user' @{ si_identity_type = 'user'; si_onprem_synced = $true; si_account_enabled = $true; si_last_sign_in = $script:Old }))
        Get-SICiSignInDays -Ci $ci -WindowDays 180 -Now $script:Now | Should -BeNullOrEmpty -Because 'an old Entra date is no proof: on-premises logons may be newer'
        Listed $ci 180 | Should -BeFalse
        (Add-SICiUnknownSignInCount -Counts @{} -Cis @($ci) -Now $script:Now)['user'] | Should -Be 1
    }
    It 'a CLOUD-ONLY account last signed in 200 days ago IS listed' {
        $ci = Build @((Rec 'entra' 'user' @{ si_identity_type = 'user'; si_account_enabled = $true; si_last_sign_in = $script:Now.AddDays(-200) }))
        [string]$ci['si_identity_origin'] | Should -Be 'cloud'
        Get-SICiSignInDays -Ci $ci -WindowDays 180 -Now $script:Now | Should -Be 200
        Listed $ci 180 | Should -BeTrue
        (Add-SICiUnknownSignInCount -Counts @{} -Cis @($ci) -Now $script:Now).Count | Should -Be 0 -Because 'a decided account is never counted as unknown'
    }
    It 'a CLOUD-ONLY account that never signed in (decided) is -1, listed when older than the window' {
        $ci = @{ si_class = 'identity'; si_identity_type = 'user'; si_identity_origin = 'cloud'; si_created = $script:Old }
        Get-SICiSignInDays -Ci $ci -WindowDays 180 -Now $script:Now | Should -Be -1
        Listed $ci 180 | Should -BeTrue
    }
    It 'a guest: the 90-day window; external guests are counted as guests' {
        $g = @{ si_class = 'identity'; si_identity_type = 'guest'; si_is_external = $true; si_unknown_fields = @('si_last_sign_in'); si_last_sign_in = $script:Now.AddDays(-60) }
        Get-SICiSignInDays -Ci $g -WindowDays 90 -Now $script:Now | Should -Be 60
        $g['si_last_sign_in'] = $script:Now.AddDays(-120)
        Get-SICiSignInDays -Ci $g -WindowDays 90 -Now $script:Now | Should -BeNullOrEmpty
        (Add-SICiUnknownSignInCount -Counts @{} -Cis @($g) -Now $script:Now)['guest'] | Should -Be 1
    }
    It 'break-glass (180 days): recent evidence on an undecided account is a sign-in (RecentUnexpectedUsage range), none = unknown (NoSignInDataSource)' {
        $bg = @{ si_class = 'identity'; si_identity_type = 'user'; si_is_break_glass = $true; si_unknown_fields = @('si_last_sign_in'); si_onprem_last_logon = $script:Now.AddDays(-5) }
        Get-SICiSignInDays -Ci $bg -WindowDays 180 -Now $script:Now | Should -Be 5
        $bg.Remove('si_onprem_last_logon')
        Get-SICiSignInDays -Ci $bg -WindowDays 180 -Now $script:Now | Should -BeNullOrEmpty
    }
    It 'a disabled account, a device, an account created inside the window are not counted' {
        $cis = @(
            @{ si_class = 'identity'; si_identity_type = 'user'; si_account_enabled = $false; si_unknown_fields = @('si_last_sign_in') },
            @{ si_class = 'device'; si_unknown_fields = @('si_last_sign_in') },
            @{ si_class = 'identity'; si_identity_type = 'user'; si_created = $script:Now.AddDays(-10); si_unknown_fields = @('si_last_sign_in') })
        (Add-SICiUnknownSignInCount -Counts @{} -Cis $cis -Now $script:Now).Count | Should -Be 0
        Format-SICiUnknownSignInLine -Counts @{} | Should -Be ''
    }
}

Describe 'the reports carry the rule (KQL, both copies of each report)' {
    It '<R> -- the evidence, the undecided rule and no unknown row' -ForEach @(
        @{ R = 'Identity_StaleUser_NoLogin180Days_Summary'; W = 180; Where = '| where LastSignInDays > 180 or (LastSignInDays == -1 and CreatedDays > 180)' },
        @{ R = 'Identity_StaleUser_NoLogin180Days_Detailed'; W = 180; Where = '| where LastSignInDays > 180 or (LastSignInDays == -1 and CreatedDays > 180)' },
        @{ R = 'Identity_StaleGuest_NoLogin90Days_Summary'; W = 90; Where = '| where LastSignInDays > 90 or (LastSignInDays == -1 and CreatedDays > 90)' },
        @{ R = 'Identity_StaleGuest_NoLogin90Days_Detailed'; W = 90; Where = '| where LastSignInDays > 90 or (LastSignInDays == -1 and CreatedDays > 90)' },
        @{ R = 'Identity_BreakGlass_Anomaly_Summary'; W = 180; Where = '| where LastSignInDays <= 30 or LastSignInDays > 180 or LastSignInDays == -1 or isnull(LastSignInDays)' },
        @{ R = 'Identity_BreakGlass_Anomaly_Detailed'; W = 180; Where = '| where LastSignInDays <= 30 or LastSignInDays > 180 or LastSignInDays == -1 or isnull(LastSignInDays)' }) {
        $t = ReportText $R
        $t | Should -Not -BeNullOrEmpty
        $t | Should -Match ([regex]::Escape('| extend _signInSeen = iff(isnull(si_last_sign_in) or (isnotnull(si_onprem_last_logon) and si_onprem_last_logon > si_last_sign_in), si_onprem_last_logon, si_last_sign_in)'))
        $t | Should -Match ([regex]::Escape('| extend _signInDays = datetime_diff(''day'', now(), _signInSeen), _signInUnknown = coalesce(set_has_element(si_unknown_fields, "si_last_sign_in"), false)'))
        $t | Should -Match ([regex]::Escape(('| extend LastSignInDays = case(isnull(_signInDays), iff(_signInUnknown, long(null), long(-1)), _signInUnknown and _signInDays > {0}, long(null), _signInDays)' -f $W)))
        $t | Should -Match ([regex]::Escape($Where))
        $t | Should -Not -Match 'LastSignInDays = iff\(set_has_element' -Because 'the old rule is gone from this report'
        $t | Should -Match 'si_onprem_last_logon = todatetime\(column_ifexists\("si_onprem_last_logon", datetime\(null\)\)\)'
    }
    It 'the inactivity reports have one label each -- no "no data source" state' {
        foreach ($r in 'Identity_StaleUser_NoLogin180Days_Summary', 'Identity_StaleUser_NoLogin180Days_Detailed', 'Identity_StaleGuest_NoLogin90Days_Summary', 'Identity_StaleGuest_NoLogin90Days_Detailed') {
            (ReportText $r) | Should -Not -Match 'no data source for the last sign-in' -Because $r
        }
    }
    It 'every report''s asset block carries si_onprem_last_logon, and the shipped asset fields list it' {
        $script:RACiAssetFields.Contains('si_onprem_last_logon') | Should -BeTrue
        $script:RACiAssetFields['si_onprem_last_logon'] | Should -Be 'datetime'
        $blocks = [regex]::Matches($script:Yaml, '(?s)//__SI_CI_ASSET_BEGIN__.*?//__SI_CI_ASSET_END__')
        $blocks.Count | Should -BeGreaterThan 20
        foreach ($b in $blocks) { $b.Value | Should -Match 'si_onprem_last_logon = todatetime' }
    }
}

Describe 'wiring and cost' {
    It 'the CI build counts the undecided sign-ins and says them once (SI-CiBuildRun.ps1)' {
        $run = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\data-model\SI-CiBuildRun.ps1'))
        $run | Should -Match ([regex]::Escape('Add-SICiUnknownSignInCount -Counts $unknownSignInCounts -Cis $docs -Now $now'))
        $run | Should -Match ([regex]::Escape('Format-SICiUnknownSignInLine -Counts $unknownSignInCounts'))
        $run | Should -Match ([regex]::Escape("if (`$unkSignIn) { & `$Log 'INFO' `$unkSignIn }"))
    }
    It 'the count reads nothing and queries nothing (pure)' {
        $src = (Get-Command Add-SICiUnknownSignInCount).Definition + (Get-Command Get-SICiSignInDays).Definition + (Get-Command Get-SICiSignInEvidence).Definition + (Get-Command Format-SICiUnknownSignInLine).Definition
        $src | Should -Not -Match 'Invoke-SIHuntingQuery|Invoke-RestMethod|Invoke-WebRequest|Invoke-Sqlcmd|SqlConnection|\$Sql\b'
    }
}
