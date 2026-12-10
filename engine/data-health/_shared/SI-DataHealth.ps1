#Requires -Version 5.1
<#
    SECURITYINSIGHT PRO -- THE DATA HEALTH MODEL (CR2, REQUIREMENTS #656; framework DOCS/REQUIREMENTS.md §12.11d).
    SecurityInsight ONLY (owner 2026-10-14: "it is solely for si"): nothing here is shared with or aligned to another product.

    Every day SecurityInsight checks its OWN data, read-only, as its engine identity:
      (a) COLLECTIONS  per source (RUN-WEIGHT-1, 2026-12-01: only seconds-cost reads in a customer's run -- no source is
                       listed whole any more):
                         * THE COUNT -- how many records the source holds against how many the newest collection holds:
                           the count the collection itself recorded when it read the source (the producer's count), else
                           the source's own cheap count (Graph $count, a Resource Graph count, an advanced hunting count).
                           What the source holds and SecurityInsight does not is MISSING. A cheap count that can answer
                           short (Defender for Cloud: Resource Graph no longer answers for some subscriptions; the
                           collection reads those from the assessments API and records no count) and says 0 while the
                           collection holds records is checked by the sample read by id: records there = that count is not
                           used (3.1.84); none there either = the source is empty -- absence by BOTH paths stays anomalous;
                         * THE FIELDS -- a small fixed sample of the newest collection's records (SampleSize, default 50; a
                           parameter), each read by id from the source: key fields equal?
      (b) RISK ANALYSIS the same fixed sample of the in-scope devices re-asked from Defender for Endpoint and compared with
                       the stored findings, per report.
    A source / report is ANOMALOUS when what does not match is MORE than its margin: max(minimum, floor(sampled x percent)).
    A source whose sample covers every stored record is judged in ONE sum, missing + differing (exactly the rule before);
    a larger one is judged per part: the missing against the margin of the source's count, the differing against the
    margin of the sample (Get-SIDataHealthSourceJudgement).
    What does not match because the SOURCE changed after the collection (a CVE fixed since, a CVE published since, a field
    the source changed since) is DRIFT (#747): counted and said separately, never against the margin.
    The install is Healthy or Unhealthy: Healthy -> Unhealthy after THREE anomalous cycles in a row, Unhealthy -> Healthy
    after ONE good cycle. A cycle that could not check every source (and found nothing anomalous) changes nothing.
    While Unhealthy every data-out channel is HELD (plan only, nothing written outside); a SuperAdmin may let ONE channel
    through with a reason, until the install is Healthy again.

    This file is PURE: the catalog, the sample, the comparisons, the verdicts, the state step, the hold decision and the
    health record for Invardia (counts only -- never a name, id, UPN, host or value). The reads are in
    ..\Invoke-SIDataHealth.ps1, the run behind seams in SI-DataHealthRun.ps1, the database in SI-DataHealthStore.ps1.
    PowerShell 5.1 and 7: no ?. / ??, no ternary.
#>

# The approved defaults (owner 2026-10-14, "defaults approved as proposed, editable by an Admin"): margin percent per source,
# at least 5 records. The sample (RUN-WEIGHT-1, 2026-12-01): a fixed number of records per source, all when fewer -- the
# cycle's -SampleSize parameter (default 50); the counts, not the sample, are what scales with the tenant.
$script:SIDataHealth = @{
    SampleSize      = 50
    MarginMinimum   = 5
    # a record of the newest collection carries that collection's time; a record older than the newest collection by more
    # than this was NOT in it (runs are daily; shards and engines of one run land within minutes of each other)
    PresentToleranceHours = 6
    UnhealthyAfter  = 3
    MaxSources      = 50
    MaxReports      = 200
    MaxWireBytes    = 32768
    Product         = 'securityinsight'
    # 3.1.88 the counts of every source and report of the cycle (results[]) -- the contract agreed with Invardia 2026-12-09
    # (option a): at most MaxResults items, a name of at most ResultNameMax characters; behind SI_Telemetry_SendHealthCounts,
    # ON by default since 3.1.88 (SendCountsOn): Invardia's intake (datahealth.ts) takes them -- live in back office 1.0.1728, 2026-12-09
    MaxResults      = 40
    ResultNameMax   = 64
    ResultVerdicts  = @('anomalous', 'not-checked', 'ok', 'not-used')
    SendCountsOn    = $true
}

function Get-SIDataHealthSourceCatalog {
    <#
        PURE. The sources of check (a), in order. Id = the wire id; Provider / RecordType = where the newest collection keeps
        the records (sidata.CiRecord, RecordKey '<provider>:<source id lower-cased>'); Fields = the key fields compared:
        Source = the name in the source read, Stored = the SI field in the record (DocJson), Kind = lower | bool | number.
        A source value that is empty is not compared (nothing to compare with). ByRecordType: the value a record of that
        record type IS when it does not carry the field -- an Azure public IP address is a public_ip record (same key as
        an Azure resource), and the azure mapping writes si_azure_resource_type on azure_resource records only; a type the
        record does carry is compared as it is, so a public IP stored as something else still differs.
        RUN-WEIGHT-1 (2026-12-01): StoredTypes = every record type of the provider the source's records are stored as (an
        Azure public IP is a public_ip record, the rest azure_resource -- both are counted and sampled); ProducerCount = the
        count the collection recorded when it read the source (cfg.InstallState 'TenantSize', SI-TenantSizeMark.ps1), '' =
        none; ActiveDays = the window the source's cheap count covers (Defender devices: the devices advanced hunting saw in
        the 30 days before the collection), the stored side is counted over the same window -- like with like.
    #>
    @(
        [pscustomobject]@{ Id = 'entra-users';     Label = 'Entra users';                         Provider = 'entra'; RecordType = 'user';              MarginPercent = 1; Setting = 'SI_DataHealth_Margin_EntraUsers'
                           StoredTypes = @('user'); ProducerCount = 'users'; ActiveDays = 0
                           Fields = @(@{ Source = 'userPrincipalName'; Stored = 'si_upn'; Kind = 'lower' }, @{ Source = 'accountEnabled'; Stored = 'si_account_enabled'; Kind = 'bool' }) }
        [pscustomobject]@{ Id = 'entra-apps';      Label = 'Entra apps and service principals'    ; Provider = 'entra'; RecordType = 'service_principal'; MarginPercent = 1; Setting = 'SI_DataHealth_Margin_EntraApps'
                           StoredTypes = @('service_principal'); ProducerCount = 'servicePrincipals'; ActiveDays = 0
                           Fields = @(@{ Source = 'appId'; Stored = 'entra_app_id'; Kind = 'lower' }, @{ Source = 'accountEnabled'; Stored = 'si_account_enabled'; Kind = 'bool' }) }
        [pscustomobject]@{ Id = 'devices';         Label = 'Defender devices';                    Provider = 'mde';   RecordType = 'device';            MarginPercent = 2; Setting = 'SI_DataHealth_Margin_Devices'
                           StoredTypes = @('device'); ProducerCount = ''; ActiveDays = 30; CountMissingWarnOnly = $true
                           Fields = @(@{ Source = 'aadDeviceId'; Stored = 'entra_device_id'; Kind = 'lower' }) }
        [pscustomobject]@{ Id = 'azure';           Label = 'Azure resources';                     Provider = 'azure'; RecordType = 'azure_resource';    MarginPercent = 3; Setting = 'SI_DataHealth_Margin_Azure'
                           StoredTypes = @('azure_resource', 'public_ip'); ProducerCount = ''; ActiveDays = 0
                           Fields = @(@{ Source = 'type'; Stored = 'si_azure_resource_type'; Kind = 'lower'; ByRecordType = @{ public_ip = 'microsoft.network/publicipaddresses' } }, @{ Source = 'location'; Stored = 'si_azure_location'; Kind = 'lower' }) }
        [pscustomobject]@{ Id = 'mdc';             Label = 'Defender for Cloud recommendations';  Provider = 'mdc';   RecordType = 'azure_resource';    MarginPercent = 5; Setting = 'SI_DataHealth_Margin_DefenderForCloud'
                           StoredTypes = @('azure_resource'); ProducerCount = ''; ActiveDays = 0
                           Fields = @(@{ Source = 'unhealthy'; Stored = 'si_mdc_unhealthy_count'; Kind = 'number' }) }
        [pscustomobject]@{ Id = 'vulnerabilities'; Label = 'Vulnerabilities';                     Provider = '';      RecordType = '';                  MarginPercent = 5; Setting = 'SI_DataHealth_Margin_Vulnerabilities'
                           StoredTypes = @(); ProducerCount = ''; ActiveDays = 0
                           Fields = @() }
    )
}

function Get-SIDataHealthReportMargin {
    <# PURE. The default margin of check (b), every Risk Analysis report: 3 %. #>
    [pscustomobject]@{ Percent = 3; Setting = 'SI_DataHealth_Margin_RiskAnalysis' }
}

function ConvertTo-SIDataHealthPercent {
    <# PURE. A setting's value as a percent 0..100, or $null when it is not a number in that range. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    $d = 0.0
    if (-not [double]::TryParse(("$Value".Trim() -replace ',', '.'), [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $null }
    if ($d -lt 0 -or $d -gt 100) { return $null }
    $d
}

function Get-SIDataHealthMargins {
    <#
        PURE over -Globals (a name -> value dictionary; default: the run's globals). The margin in force per source id and
        for the reports ('risk-analysis'): @{ <id> = @{ Percent; Minimum } }. An Admin's value replaces the default; a value
        that is not a percent is ignored (the default stays, said by the caller). SI_DataHealth_MarginMinimum = the least
        number of records a margin allows (default 5).
    #>
    param([System.Collections.IDictionary]$Globals)
    $get = { param($n) if ($Globals) { if ($Globals.Contains($n)) { $Globals[$n] } else { $null } } else { Get-Variable -Name $n -Scope Global -ValueOnly -ErrorAction SilentlyContinue } }
    $min = $script:SIDataHealth.MarginMinimum
    $mv = & $get 'SI_DataHealth_MarginMinimum'
    if ($null -ne $mv -and "$mv" -match '^\s*\d+\s*$') { $min = [int]"$mv" }
    $out = @{}
    foreach ($s in (Get-SIDataHealthSourceCatalog)) {
        $p = ConvertTo-SIDataHealthPercent (& $get $s.Setting); if ($null -eq $p) { $p = [double]$s.MarginPercent }
        $out[$s.Id] = [pscustomobject]@{ Percent = $p; Minimum = $min }
    }
    $rm = Get-SIDataHealthReportMargin
    $p = ConvertTo-SIDataHealthPercent (& $get $rm.Setting); if ($null -eq $p) { $p = [double]$rm.Percent }
    $out['risk-analysis'] = [pscustomobject]@{ Percent = $p; Minimum = $min }
    $out
}

function Get-SIDataHealthSampleSize {
    <# PURE. How many of -Count records are read by id: all when -Size or fewer, else -Size (RUN-WEIGHT-1, 2026-12-01: a
       fixed sample -- the count of each source, not the sample, is what follows the tenant's size; it was 10 %, at least
       50). -Size below 1 = the default. #>
    param([Parameter(Mandatory)][long]$Count, [int]$Size = $script:SIDataHealth.SampleSize)
    if ($Size -lt 1) { $Size = $script:SIDataHealth.SampleSize }
    if ($Count -le 0) { return 0 }
    [int][Math]::Min([long]$Size, $Count)
}

function ConvertFrom-SIDataHealthProducerMark {
    <#
        PURE. The counts the collections recorded when they read the sources (cfg.InstallState 'TenantSize' -- written by
        engine\_shared\SI-TenantSizeMark.ps1 with the collection's own directory rights): @{ users; servicePrincipals;
        identityAt } -> @{ Users; ServicePrincipals; IdentityAt ([datetime] UTC or $null) }; $null when the value is empty
        or not JSON. A count that is absent or not a whole number is $null (never 0).
    #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    $o = $null
    try { $o = $Value | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if ($null -eq $o) { return $null }
    $out = @{ Users = $null; ServicePrincipals = $null; IdentityAt = $null }
    foreach ($pair in @(@('users', 'Users'), @('servicePrincipals', 'ServicePrincipals'))) {
        $pp = $o.PSObject.Properties[$pair[0]]; $n = 0L
        if ($pp -and $null -ne $pp.Value -and [long]::TryParse("$($pp.Value)", [ref]$n) -and $n -ge 0) { $out[$pair[1]] = $n }
    }
    # the time as the text that was written (ConvertFrom-Json on pwsh 7 would turn it into a local date)
    $m = [regex]::Match($Value, '"identityAt"\s*:\s*"([^"]*)"')
    if ($m.Success) { $out.IdentityAt = ConvertTo-SIDataHealthUtc $m.Groups[1].Value }
    $out
}

function Get-SIDataHealthProducerCount {
    <#
        PURE. The source's record count AS THE COLLECTION READ IT -- the producer's own count -- or $null when there is none
        for this source (-Source.ProducerCount ''), none was recorded, or it was not recorded by the collection being judged
        (its time more than PresentToleranceHours from -NewestCollection: a count of another day is not this collection's).
        -Mark: ConvertFrom-SIDataHealthProducerMark.
    #>
    param([Parameter(Mandatory)]$Source, [AllowNull()]$Mark, [AllowNull()]$NewestCollection)
    $name = [string]$Source.ProducerCount
    if (-not $name -or $null -eq $Mark) { return $null }
    $key = $(if ($name -eq 'users') { 'Users' } elseif ($name -eq 'servicePrincipals') { 'ServicePrincipals' } else { '' })
    if (-not $key) { return $null }
    $n = $Mark[$key]
    if ($null -eq $n) { return $null }
    $nc = ConvertTo-SIDataHealthUtc $NewestCollection; $at = $Mark.IdentityAt
    if ($null -eq $nc -or $null -eq $at) { return $null }
    if ([Math]::Abs(($at - $nc).TotalHours) -gt $script:SIDataHealth.PresentToleranceHours) { return $null }
    [long]$n
}

function Get-SIDataHealthSourceJudgement {
    <#
        PURE (RUN-WEIGHT-1, 2026-12-01). One source of check (a) from its COUNT and its SAMPLE:
          -SourceCount   how many records the source holds (the producer's count, else the source's own count)
          -StoredCount   how many the newest collection holds
          -Compare       Compare-SIDataHealthSource over the sampled records the source still holds (Sampled; FieldMismatches; Drift)
          -Whole         the sample read EVERY stored record (the source has no more than the sample size)
          -Gone / -Asked the sampled records the source no longer holds, of those it was asked about (failed reads left
                         out). With -CountIsNow (the source's own count, taken now): those records were in the source at the
                         collection and were deleted since -- the count no longer has them, so neither does the stored side:
                         the stored count less the gone part of it (exact when -Whole, else the sample's share, rounded down).
                         With the collection's own count (taken at the collection) nothing is taken off.
        MISSING = what the source holds beyond the newest collection: max(0, SourceCount - what SecurityInsight still holds).
          * an empty source while the collection holds records: anomalous, said (as before);
          * -Whole: ONE sum, missing + differing - drift, against the margin of the source's count -- the rule before,
            when every record was read;
          * else per part: the missing against the margin of the source's count; the differing (less the drift) against
            the margin of the sample -- each with the source's own percent and minimum.
          * -CountShort (3.1.84): the source's own count answered NO records while the sample read by id found records in
            the source (Defender for Cloud: Resource Graph no longer answers for some subscriptions the assessments API
            answers for -- the collection read them there). That count proves nothing: MISSING is not judged from it
            (absence is never proof), the sampled fields are judged against the margin of the sample. The source is never
            called empty because one of its read paths is; when the by-id read finds nothing either, the caller does not
            set it and the empty-source rule stands.
        Returns @{ Sampled (= SourceCount; with -CountShort the sampled records the source answered for); Found; Missing;
        FieldMismatches; Drift; Allowed; FieldsRead; FieldsAllowed; Verdict; Why }.
    #>
    param([long]$SourceCount, [long]$StoredCount, [AllowNull()]$Compare, [switch]$Whole, [Parameter(Mandatory)]$Margin,
          [long]$Gone = 0, [long]$Asked = 0, [switch]$CountIsNow, [switch]$MissingWarnOnly, [switch]$CountShort)
    $read = 0L; $mism = 0L; $drift = 0L
    if ($Compare) { $read = [long]$Compare.Sampled; $mism = [long]$Compare.FieldMismatches; $drift = [long]$Compare.Drift }
    if ($CountShort -and $read -gt 0) {
        $fAllowed = Get-SIDataHealthAllowed -Sampled $read -Margin $Margin
        $found = $read; if ($Compare.PSObject.Properties['Found'] -and $null -ne $Compare.Found) { $found = [long]$Compare.Found }
        $d = Get-SIDataHealthDiffer -Missing 0 -Mismatches $mism -Drift $drift
        $v = $(if ($d -gt $fAllowed) { 'anomalous' } else { 'ok' })
        $why = ('the source''s own count answered no records while {0} sampled record(s) were read from it by id -- that count is not used (one of the source''s read paths answers short, as the collection saw); fields: {0} sampled record(s) read from the source, {1} differing (allowed {2})' -f $read, $d, $fAllowed)
        return [pscustomobject]@{ Sampled = $read; Found = $found; Missing = 0L; FieldMismatches = $mism; Drift = $drift; Allowed = $fAllowed; FieldsRead = $read; FieldsAllowed = $fAllowed; Verdict = $v; Why = $why; WarnMissing = $false }
    }
    $src = [long][Math]::Max(0L, $SourceCount); $st = [long][Math]::Max(0L, $StoredCount)
    $held = $st
    if ($CountIsNow -and $Gone -gt 0 -and $Asked -gt 0) {
        $g = $(if ($Whole) { [long]$Gone } else { [long][Math]::Floor([double]$Gone * $st / [double]$Asked) })
        $held = [long][Math]::Max(0L, $st - $g)
    }
    $missing = [long][Math]::Max(0L, $src - $held)
    $allowed = Get-SIDataHealthAllowed -Sampled $src -Margin $Margin
    $fAllowed = Get-SIDataHealthAllowed -Sampled $read -Margin $Margin
    $why = ''
    if ($src -le 0) {
        $v = Get-SIDataHealthVerdict -Sampled 0 -Differ 0 -Margin $Margin -StoredCount $st
        if ($st -gt 0) { $why = ('the source answered with no records while the newest collection holds {0}' -f $st) }
        return [pscustomobject]@{ Sampled = 0L; Found = 0L; Missing = 0L; FieldMismatches = $mism; Drift = $drift; Allowed = $allowed; FieldsRead = $read; FieldsAllowed = $fAllowed; Verdict = $v; Why = $why }
    }
    # 3.1.66 review M1: a count of a DIFFERENT set than the collection's (-MissingWarnOnly: Defender's devices seen in 30 days,
    # offboarded / re-onboarded ids included) says its missing records only -- they never make the source anomalous (never
    # Unhealthy, never a data-out hold) until both numbers are compared on internal; the sampled fields still judge
    $judgedMissing = $(if ($MissingWarnOnly) { 0L } else { $missing })
    if ($Whole) {
        $v = Get-SIDataHealthVerdict -Sampled $src -Differ (Get-SIDataHealthDiffer -Missing $judgedMissing -Mismatches $mism -Drift $drift) -Margin $Margin
    } else {
        $v = 'ok'
        if ($judgedMissing -gt $allowed) { $v = 'anomalous' }
        if ((Get-SIDataHealthDiffer -Missing 0 -Mismatches $mism -Drift $drift) -gt $fAllowed) { $v = 'anomalous' }
        $why = ('fields: {0} sampled record(s) read from the source, {1} differing (allowed {2})' -f $read, ($mism - [Math]::Min($mism, $drift)), $fAllowed)
    }
    if ($missing -gt 0) { $why = @(@(('{0} record(s) the source holds are not in the newest collection (source {1}, SecurityInsight {2})' -f $missing, $src, $held), $why) | Where-Object { $_ }) -join '; ' }
    $warn = [bool]($MissingWarnOnly -and $missing -gt $allowed)
    if ($warn) { $why = $why + ' -- said only: the source''s count covers another set than the collection (it never makes this source anomalous or holds data out)' }
    [pscustomobject]@{ Sampled = $src; Found = [long][Math]::Min($src, $held); Missing = $missing; FieldMismatches = $mism; Drift = $drift; Allowed = $allowed; FieldsRead = $read; FieldsAllowed = $fAllowed; Verdict = $v; Why = $why; WarnMissing = $warn }
}

function Select-SIDataHealthSample {
    <#
        PURE but for the random numbers. -Size items of -Items, picked at random (a partial Fisher-Yates shuffle) -- a
        different pick every day (owner: "randomize this so it is not the same objects every time"). -Seed makes it
        repeatable (tests).
    #>
    param([AllowEmptyCollection()][object[]]$Items = @(), [Parameter(Mandatory)][int]$Size, [AllowNull()]$Seed)
    $a = @($Items | Where-Object { $null -ne $_ })
    if ($Size -le 0) { return }
    if ($Size -ge $a.Count) { return $a }
    $rnd = if ($null -ne $Seed) { New-Object System.Random ([int]$Seed) } else { New-Object System.Random }
    for ($i = 0; $i -lt $Size; $i++) {
        $j = $rnd.Next($i, $a.Count)
        $t = $a[$i]; $a[$i] = $a[$j]; $a[$j] = $t
    }
    $a[0..($Size - 1)]
}

function Get-SIDataHealthAllowed {
    <# PURE. How many of -Sampled may differ: max(minimum, floor(sampled x percent / 100)). #>
    param([long]$Sampled, [Parameter(Mandatory)]$Margin)
    [long][Math]::Max([double]$Margin.Minimum, [Math]::Floor($Sampled * [double]$Margin.Percent / 100.0))
}

function ConvertTo-SIDataHealthValue {
    <# PURE. A key field's value as compared: lower | bool | number; '' = empty (not compared). #>
    param([AllowNull()]$Value, [string]$Kind = 'lower')
    if ($null -eq $Value) { return '' }
    if ($Value -is [System.Array]) { $Value = @($Value)[0]; if ($null -eq $Value) { return '' } }
    $s = "$Value".Trim()
    if ($s -eq '') { return '' }
    switch ($Kind) {
        'bool' {
            if ($Value -is [bool]) { return $(if ($Value) { 'true' } else { 'false' }) }
            if ($s -match '^(?i)(true|1|yes)$') { return 'true' }
            if ($s -match '^(?i)(false|0|no)$') { return 'false' }
            return $s.ToLowerInvariant()
        }
        'number' {
            $d = 0.0
            if ([double]::TryParse($s, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d.ToString('R', [Globalization.CultureInfo]::InvariantCulture) }
            return $s
        }
        default { return $s.ToLowerInvariant() }
    }
}

function Get-SIDataHealthItem {
    <# PURE. A value of a row whatever the row is (dictionary / object); $null when absent. #>
    param($Row, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Row) { return $null }
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($Name)) { return $Row[$Name] } else { return $null } }
    $p = $Row.PSObject.Properties[$Name]; if ($p) { return $p.Value }
    $null
}

function ConvertTo-SIDataHealthUtc {
    param($Value)
    if ($null -eq $Value -or "$Value" -eq '') { return $null }
    # a time from SQL has no kind: it IS UTC (every time SecurityInsight stores is UTC), never local
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $d = [datetime]::MinValue
    if ([datetime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AdjustToUniversal, AssumeUniversal', [ref]$d)) { return $d }
    $null
}

function Get-SIDataHealthEligible {
    <#
        PURE. The source's records that the newest collection can be asked about: a record the source says was CREATED
        after the newest collection (-NewestCollection) is not expected in it yet and is left out (not a miss).
        -Rows: @{ Key; Name; Created; Values }.
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [AllowNull()]$NewestCollection)
    $nc = ConvertTo-SIDataHealthUtc $NewestCollection
    foreach ($r in @($Rows)) {
        if ($null -eq $r -or -not "$(Get-SIDataHealthItem $r 'Key')".Trim()) { continue }
        $c = ConvertTo-SIDataHealthUtc (Get-SIDataHealthItem $r 'Created')
        if ($nc -and $c -and $c -gt $nc) { continue }
        $r
    }
}

function Compare-SIDataHealthSource {
    <#
        PURE. Check (a) for ONE source: the sampled source rows (-Sampled: @{ Key; Name; Values }) looked up in the newest
        collection (-Stored: record key -> @{ CollectionTime; RecordType; Values } -- keys compared without case). A record is FOUND when
        it is there and was in the newest collection (its collection time within PresentToleranceHours of -NewestCollection);
        a found record's key fields that differ from the source make one FIELD MISMATCH (one per record).
        DRIFT (#747): a field mismatch of a record the SOURCE says it changed AFTER the record was collected (the row's
        Modified -- e.g. a Defender for Cloud assessment's status change -- later than the record's collection time) is
        explained by time, not a defect: it stays counted in FieldMismatches and is ALSO counted in Drift, which the verdict
        takes off (Get-SIDataHealthDiffer). A row without Modified is never drift. A missing record is never drift.
        Returns @{ Sampled; Found; Missing; FieldMismatches; Drift; Problems = @(@{ Key; Name; Problem }) } -- the problems
        are for the install's own Data health page; they never leave the install.
    #>
    param([Parameter(Mandatory)]$Source, [AllowEmptyCollection()][object[]]$Sampled = @(), [System.Collections.IDictionary]$Stored = @{},
          [AllowNull()]$NewestCollection)
    $nc = ConvertTo-SIDataHealthUtc $NewestCollection
    $tol = $script:SIDataHealth.PresentToleranceHours
    $lookup = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($k in @($Stored.Keys)) { $lookup[[string]$k] = $Stored[$k] }
    $found = 0L; $missing = 0L; $mism = 0L; $n = 0L; $drift = 0L
    $problems = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Sampled)) {
        if ($null -eq $r) { continue }
        $n++
        $key = [string](Get-SIDataHealthItem $r 'Key'); $name = [string](Get-SIDataHealthItem $r 'Name')
        $st = $null
        if (-not $lookup.TryGetValue($key, [ref]$st) -or $null -eq $st) {
            $missing++; $problems.Add([pscustomobject]@{ Key = $key; Name = $name; Problem = 'not in the newest collection' }); continue
        }
        $ct = ConvertTo-SIDataHealthUtc (Get-SIDataHealthItem $st 'CollectionTime')
        if ($nc -and $ct -and $ct -lt $nc.AddHours(-$tol)) {
            $missing++; $problems.Add([pscustomobject]@{ Key = $key; Name = $name; Problem = ('not in the newest collection (last collected {0:yyyy-MM-dd HH:mm} UTC)' -f $ct) }); continue
        }
        $found++
        $sv = Get-SIDataHealthItem $r 'Values'; $tv = Get-SIDataHealthItem $st 'Values'
        $diff = New-Object System.Collections.Generic.List[string]
        foreach ($f in @($Source.Fields)) {
            $a = ConvertTo-SIDataHealthValue (Get-SIDataHealthItem $sv ([string]$f.Source)) ([string]$f.Kind)
            if ($a -eq '') { continue }
            $b = ConvertTo-SIDataHealthValue (Get-SIDataHealthItem $tv ([string]$f.Stored)) ([string]$f.Kind)
            if ($b -eq '' -and $f.ByRecordType) {
                $rt = [string](Get-SIDataHealthItem $st 'RecordType')
                if ($rt -and $f.ByRecordType.Contains($rt)) { $b = ConvertTo-SIDataHealthValue $f.ByRecordType[$rt] ([string]$f.Kind) }
            }
            if ($a -ne $b) { $diff.Add([string]$f.Source) }
        }
        if ($diff.Count) {
            $mism++
            # changed in the source after this record was collected (its own collection time, else the newest collection's)
            $mod = ConvertTo-SIDataHealthUtc (Get-SIDataHealthItem $r 'Modified')
            $at = $ct; if ($null -eq $at) { $at = $nc }
            if ($mod -and $at -and $mod -gt $at) {
                $drift++
                $problems.Add([pscustomobject]@{ Key = $key; Name = $name; Problem = ('differs from the source: {0} -- changed in the source {1:yyyy-MM-dd HH:mm} UTC, after the collection (drift)' -f ($diff -join ', '), $mod) })
            } else {
                $problems.Add([pscustomobject]@{ Key = $key; Name = $name; Problem = ('differs from the source: ' + ($diff -join ', ')) })
            }
        }
    }
    [pscustomobject]@{ Sampled = $n; Found = $found; Missing = $missing; FieldMismatches = $mism; Drift = $drift; Problems = $problems.ToArray() }
}

function Compare-SIDataHealthVulnerabilities {
    <#
        PURE. Check (b), and the 'vulnerabilities' source of check (a), from ONE re-ask of Defender for the sampled assets.
          -Assets    the sampled in-scope assets: @{ MdeId; Name }
          -Defender  MdeId (lower) -> the CVE ids Defender reports for the machine now; $null for a machine whose read failed
                     (it is left out, counted in NotRead)
          -Stored    the stored CVE findings of the newest complete collection for those assets: @{ MdeId; Report; Cve }
        Per asset: the 'vulnerabilities' source counts Defender's CVEs (sampled) and how many SI holds in ANY report (found).
        Per report, over the assets that report holds rows for: matched = its CVEs Defender still reports; extra = its CVEs
        Defender no longer reports; missing = Defender's CVEs of the asset the report does not hold.
        DRIFT (#747) -- a difference explained by a change in Defender AFTER the stored collection, counted in Drift on top of
        Missing / Extra (the verdict takes it off, Get-SIDataHealthDiffer; the columns keep their meaning):
          * every EXTRA: the stored collection holds the CVE and Defender no longer reports it for the machine -- the machine
            was patched (or the CVE otherwise resolved) since the collection. Defender's machine read reports only what is
            open NOW and carries no fixed-on time, so the stored finding itself (it was in the collection) is the proof that
            the change came after the collection;
          * a MISSING CVE that was NEW ON THE DEVICE after the collection (-CollectionTime) -- it was not on the device when
            the collection was made. Judged (2026-11-20) by when Defender FIRST SAW the CVE on that device: the Defender
            item's FirstSeen, else the first sighting a newer collection stored for it (-Newer: its SourceFirstDetected,
            Defender's firstSeenTimestamp of the device-CVE pair). Only when neither is known, by the CVE's publication (the
            item's Published) -- a browser CVE batch is published BEFORE Defender attaches it to a device hours later, so
            the publication alone called those SI misses (one install, 2026-11-19: 12,288 "missing", all first seen after the
            collection);
          * a MISSING CVE a NEWER complete collection already holds for that device (-Newer) -- SI has it.
        A missing CVE that was on the device at the collection's time (first seen before it -- or, with no first sighting,
        published before it -- and in no newer collection) stays a real miss: SecurityInsight never holds fewer findings
        than the source.
        Returns @{ Source = @{ Sampled; Found; Missing; Drift }; Reports = @(@{ Report; Sampled; Matched; Missing; Extra;
        Drift; FixedSince; NewSince }); Assets; NotRead; Problems }.
    #>
    param([AllowEmptyCollection()][object[]]$Assets = @(), [System.Collections.IDictionary]$Defender = @{}, [AllowEmptyCollection()][object[]]$Stored = @(),
          # CR2: { param([string]$Report, [string]$Cve, $LastModified) } -> would THAT report keep this CVE? (the report's own
          # exclusions: excluded CVEs, the CVE minimum age -- Test-RAInScopeFinding). Not given = every CVE is expected.
          [scriptblock]$InScope,
          # #747: the stored collection's time (sidata.Collection.CollectionTime); not given = no missing CVE is drift by time
          [AllowNull()]$CollectionTime,
          # 2026-11-20: the CVEs a NEWER complete collection holds for the sampled devices: @{ MdeId; Cve; FirstSeen } (FirstSeen:
          # Defender's first sighting of the device-CVE pair as that collection stored it; may be empty). Not given = none.
          [AllowEmptyCollection()][object[]]$Newer = @())
    $collAt = ConvertTo-SIDataHealthUtc $CollectionTime
    $newerBy = @{}
    foreach ($n in @($Newer)) {
        if ($null -eq $n) { continue }
        $nm = ([string](Get-SIDataHealthItem $n 'MdeId')).ToLowerInvariant(); $nc = ([string](Get-SIDataHealthItem $n 'Cve')).Trim().ToUpperInvariant()
        if (-not $nm -or -not $nc) { continue }
        if (-not $newerBy.ContainsKey($nm)) { $newerBy[$nm] = @{} }
        $nf = ConvertTo-SIDataHealthUtc (Get-SIDataHealthItem $n 'FirstSeen')
        if (-not $newerBy[$nm].ContainsKey($nc) -or ($null -ne $nf -and ($null -eq $newerBy[$nm][$nc] -or $nf -lt $newerBy[$nm][$nc]))) { $newerBy[$nm][$nc] = $nf }
    }
    $byAsset = @{}
    foreach ($s in @($Stored)) {
        if ($null -eq $s) { continue }
        $m = ([string](Get-SIDataHealthItem $s 'MdeId')).ToLowerInvariant(); $cve = ([string](Get-SIDataHealthItem $s 'Cve')).Trim().ToUpperInvariant()
        $rep = [string](Get-SIDataHealthItem $s 'Report')
        if (-not $m -or -not $cve) { continue }
        if (-not $byAsset.ContainsKey($m)) { $byAsset[$m] = @{} }
        if (-not $byAsset[$m].ContainsKey($rep)) { $byAsset[$m][$rep] = New-Object 'System.Collections.Generic.HashSet[string]' }
        [void]$byAsset[$m][$rep].Add($cve)
    }
    $src = @{ Sampled = 0L; Found = 0L; Missing = 0L; Drift = 0L }
    $reports = [ordered]@{}
    $problems = New-Object System.Collections.Generic.List[object]
    $notRead = 0; $assetsChecked = 0
    foreach ($a in @($Assets)) {
        if ($null -eq $a) { continue }
        $m = ([string](Get-SIDataHealthItem $a 'MdeId')).ToLowerInvariant(); $name = [string](Get-SIDataHealthItem $a 'Name')
        if (-not $m) { continue }
        if (-not $Defender.Contains($m) -or $null -eq $Defender[$m]) { $notRead++; continue }
        $assetsChecked++
        $dset = New-Object 'System.Collections.Generic.HashSet[string]'
        $dmod = @{}
        $dnew = New-Object 'System.Collections.Generic.HashSet[string]'
        $newerMine = @{}; if ($newerBy.ContainsKey($m)) { $newerMine = $newerBy[$m] }
        foreach ($c in @($Defender[$m])) {
            # a CVE id, or @{ Cve; LastModified; Published; FirstSeen } (LastModified: the date the report's minimum age is
            # judged by; FirstSeen: when Defender first saw the CVE on THIS device; Published: when the CVE was published)
            $cv = ''; $lm = $null; $pb = $null; $fs = $null
            if ($c -is [string]) { $cv = $c } else { $cv = [string](Get-SIDataHealthItem $c 'Cve'); $lm = Get-SIDataHealthItem $c 'LastModified'; $pb = Get-SIDataHealthItem $c 'Published'; $fs = Get-SIDataHealthItem $c 'FirstSeen' }
            $cv = $cv.Trim().ToUpperInvariant()
            if ($cv) {
                [void]$dset.Add($cv); $dmod[$cv] = $lm
                # new on the device after the collection: by Defender's first sighting on the device, else by the publication
                $fu = ConvertTo-SIDataHealthUtc $fs
                if ($null -eq $fu -and $newerMine.ContainsKey($cv)) { $fu = $newerMine[$cv] }
                if ($collAt) {
                    if ($null -ne $fu) { if ($fu -gt $collAt) { [void]$dnew.Add($cv) } }
                    else { $pu = ConvertTo-SIDataHealthUtc $pb; if ($pu -and $pu -gt $collAt) { [void]$dnew.Add($cv) } }
                }
                # a newer complete collection already holds it on this device: SI has it -- drift, not a miss
                if ($newerMine.ContainsKey($cv)) { [void]$dnew.Add($cv) }
            }
        }
        $keep = { param($rep, $cve) if (-not $InScope) { return $true }; try { [bool](& $InScope $rep $cve $dmod[$cve]) } catch { $true } }
        $mine = @{}; if ($byAsset.ContainsKey($m)) { $mine = $byAsset[$m] }
        $all = New-Object 'System.Collections.Generic.HashSet[string]'
        foreach ($rep in @($mine.Keys)) { foreach ($c in $mine[$rep]) { [void]$all.Add($c) } }
        # the 'vulnerabilities' source: Defender's CVEs of the device that at least ONE of its reports would keep
        $expected = @(foreach ($c in $dset) { if ($all.Contains($c)) { $c; continue }; foreach ($rep in @($mine.Keys)) { if (& $keep $rep $c) { $c; break } } })
        if ($mine.Count -eq 0) { $expected = @($dset) }
        $src.Sampled += $expected.Count
        $f = 0; $fd = 0; foreach ($c in $expected) { if ($all.Contains($c)) { $f++ } elseif ($dnew.Contains($c)) { $fd++ } }
        $src.Found += $f; $src.Missing += ($expected.Count - $f); $src.Drift += $fd
        $realMiss = $expected.Count - $f - $fd
        if ($realMiss -gt 0) { $problems.Add([pscustomobject]@{ Key = $m; Name = $name; Problem = ('{0} vulnerability(ies) Defender reports are not in any report' -f $realMiss) }) }
        if ($fd -gt 0) { $problems.Add([pscustomobject]@{ Key = $m; Name = $name; Problem = ('{0} vulnerability(ies) new on the device after the collection (or already in a newer collection) are not in this collection''s reports (drift)' -f $fd) }) }
        foreach ($rep in @($mine.Keys)) {
            if (-not $reports.Contains($rep)) { $reports[$rep] = @{ Report = $rep; Sampled = 0L; Matched = 0L; Missing = 0L; Extra = 0L; Drift = 0L; FixedSince = 0L; NewSince = 0L } }
            $r = $reports[$rep]; $set = $mine[$rep]
            $mt = 0; $ex = 0; foreach ($c in $set) { if ($dset.Contains($c)) { $mt++ } else { $ex++ } }
            # missing: what Defender reports that THIS report would keep (its own exclusions applied) and does not hold
            $mi = 0; $md = 0; foreach ($c in $dset) { if (-not $set.Contains($c) -and (& $keep $rep $c)) { $mi++; if ($dnew.Contains($c)) { $md++ } } }
            $r.Matched += $mt; $r.Extra += $ex; $r.Missing += $mi; $r.Sampled += ($mt + $ex + $mi)
            # drift: every extra (fixed since the collection) + the missing CVEs new on the device after it (or in a newer collection)
            $r.FixedSince += $ex; $r.NewSince += $md; $r.Drift += ($ex + $md)
            if ($ex -gt 0) { $problems.Add([pscustomobject]@{ Key = $m; Name = $name; Problem = ('{0}: {1} vulnerability(ies) Defender no longer reports -- fixed since the collection (drift)' -f $rep, $ex) }) }
            if ($md -gt 0) { $problems.Add([pscustomobject]@{ Key = $m; Name = $name; Problem = ('{0}: {1} vulnerability(ies) new on the device after the collection (or already in a newer collection) (drift)' -f $rep, $md) }) }
        }
    }
    [pscustomobject]@{
        Source   = [pscustomobject]$src
        Reports  = @($reports.Values | ForEach-Object { [pscustomobject]$_ })
        Assets   = $assetsChecked
        NotRead  = $notRead
        Problems = $problems.ToArray()
    }
}

function Get-SIDataHealthVerdict {
    <#
        PURE. One source's or report's verdict: ok | anomalous | not-checked. -Differ = what did not match (missing + field
        mismatches for a source; missing + extra for a report -- less the drift, Get-SIDataHealthDiffer). Nothing sampled while the newest collection HOLDS records of
        the source (-StoredCount > 0) is anomalous: the source answered empty while SecurityInsight holds its records.
    #>
    param([long]$Sampled, [long]$Differ, [Parameter(Mandatory)]$Margin, [long]$StoredCount = 0, [switch]$NotChecked)
    if ($NotChecked) { return 'not-checked' }
    if ($Sampled -le 0) { if ($StoredCount -gt 0) { return 'anomalous' } else { return 'ok' } }
    if ($Differ -gt (Get-SIDataHealthAllowed -Sampled $Sampled -Margin $Margin)) { return 'anomalous' }
    'ok'
}

function Get-SIDataHealthDiffer {
    <#
        PURE (#747). What counts against the margin: the differences (missing + field mismatches / extra) less the DRIFT --
        the part of them explained by a change in the source after the collection. Drift is a subset of the differences; it
        is never more than them and never below 0. The margin, the sample and the threshold are unchanged.
    #>
    param([long]$Missing, [long]$Mismatches, [long]$Drift = 0)
    $all = [long]$Missing + [long]$Mismatches
    $d = [long][Math]::Min([Math]::Max(0L, [long]$Drift), $all)
    $all - $d
}

function Format-SIDataHealthDriftText {
    <#
        PURE (#747). The drift in words for the verdict's reason -- '' when there is none. A report: "N fixed since the
        collection -- drift" (and "M new on the device after the collection -- drift"); a source: "N changed in the source after the
        collection -- drift".
    #>
    param([long]$Drift = 0, [long]$FixedSince = -1, [long]$NewSince = 0, [string]$Kind = 'report')
    if ($Drift -le 0) { return '' }
    $parts = New-Object System.Collections.Generic.List[string]
    if ($Kind -eq 'report') {
        if ($FixedSince -lt 0) { $FixedSince = $Drift - $NewSince }
        if ($FixedSince -gt 0) { $parts.Add(('{0} fixed since the collection -- drift' -f $FixedSince)) }
        if ($NewSince -gt 0) { $parts.Add(('{0} new on the device after the collection -- drift' -f $NewSince)) }
    } elseif ($NewSince -gt 0) {
        $parts.Add(('{0} new on the device after the collection -- drift' -f $NewSince))
    } else {
        $parts.Add(('{0} changed in the source after the collection -- drift' -f $Drift))
    }
    ($parts.ToArray() -join '; ')
}

function Get-SIDataHealthCycleVerdict {
    <#
        PURE. The cycle from its source and report results (each with a Verdict ok | anomalous | not-checked | not-used):
        Anomalous = any anomalous; Complete = none not-checked (a source that could not be READ). 'not-used' (a source this
        install holds no collection of, a part of the check that is not set up) counts neither way. Nothing checked at all =
        not complete.
    #>
    param([AllowEmptyCollection()][object[]]$Results = @())
    # 'not-used' = a source this install does not collect / the check is not set up for: neither good nor missing
    $all = @($Results | Where-Object { $_ -and [string]$_.Verdict -ne 'not-used' })
    [pscustomobject]@{
        Anomalous  = [bool](@($all | Where-Object { [string]$_.Verdict -eq 'anomalous' }).Count -gt 0)
        Complete   = [bool]($all.Count -gt 0 -and @($all | Where-Object { [string]$_.Verdict -eq 'not-checked' }).Count -eq 0)
        NotChecked = @($all | Where-Object { [string]$_.Verdict -eq 'not-checked' }).Count
    }
}

function Step-SIDataHealthState {
    <#
        PURE. The install's state after one cycle. -Previous: @{ State; Since; ConsecutiveAnomalous } ($null = the first
        cycle: an install starts Healthy). -Cycle: Get-SIDataHealthCycleVerdict.
          anomalous cycle          ConsecutiveAnomalous + 1; Healthy -> Unhealthy at the third in a row
          good cycle (complete)    ConsecutiveAnomalous = 0; Unhealthy -> Healthy
          incomplete, no anomaly   nothing changes (a source that could not be read proves nothing either way)
        Returns @{ State; Since; ConsecutiveAnomalous; Changed; From }.
    #>
    param([AllowNull()]$Previous, [Parameter(Mandatory)]$Cycle, [datetime]$NowUtc = [datetime]::UtcNow, [int]$UnhealthyAfter = $script:SIDataHealth.UnhealthyAfter)
    $now = $NowUtc.ToUniversalTime()
    $state = 'Healthy'; $since = $now; $consec = 0
    if ($Previous) {
        $ps = [string](Get-SIDataHealthItem $Previous 'State'); if ($ps -in 'Healthy', 'Unhealthy') { $state = $ps }
        $pst = ConvertTo-SIDataHealthUtc (Get-SIDataHealthItem $Previous 'Since'); if ($pst) { $since = $pst }
        $pc = Get-SIDataHealthItem $Previous 'ConsecutiveAnomalous'; if ($null -ne $pc -and "$pc" -match '^\d+$') { $consec = [int]"$pc" }
    }
    $from = $state
    if ($Cycle.Anomalous) {
        $consec++
        if ($state -eq 'Healthy' -and $consec -ge $UnhealthyAfter) { $state = 'Unhealthy'; $since = $now }
    } elseif ($Cycle.Complete) {
        $consec = 0
        if ($state -eq 'Unhealthy') { $state = 'Healthy'; $since = $now }
    }
    [pscustomobject]@{ State = $state; Since = $since; ConsecutiveAnomalous = $consec; Changed = [bool]($state -ne $from); From = $from }
}

function Get-SIDataHealthActiveOverrides {
    <#
        PURE. The SuperAdmin overrides that let a channel through NOW: not cleared, and made during the current Unhealthy
        period (on or after -State.Since) -- an override lasts until the install is Healthy again, never into a later period.
        -Overrides: rows @{ Channel; By; Role; Reason; SinceUtc; ClearedAt }.
    #>
    param([AllowNull()]$State, [AllowEmptyCollection()][object[]]$Overrides = @())
    if ($null -eq $State -or [string](Get-SIDataHealthItem $State 'State') -ne 'Unhealthy') { return }
    $since = ConvertTo-SIDataHealthUtc (Get-SIDataHealthItem $State 'Since')
    foreach ($o in @($Overrides)) {
        if ($null -eq $o) { continue }
        $cl = Get-SIDataHealthItem $o 'ClearedAt'; if ($null -ne $cl -and "$cl" -ne '') { continue }
        $at = ConvertTo-SIDataHealthUtc (Get-SIDataHealthItem $o 'SinceUtc')
        if ($since -and $at -and $at -lt $since.AddSeconds(-1)) { continue }
        if (-not "$(Get-SIDataHealthItem $o 'Channel')".Trim()) { continue }
        $o
    }
}

function Test-SIDataHealthChannelHeld {
    <#
        PURE. Is data-out channel -Channel (a connector name) held? Held = the install is Unhealthy and no active SuperAdmin
        override names the channel (without case). Returns @{ Held; Overridden; State; Since; Reason }.
    #>
    param([AllowNull()]$State, [AllowEmptyCollection()][object[]]$Overrides = @(), [Parameter(Mandatory)][string]$Channel)
    $st = [string](Get-SIDataHealthItem $State 'State')
    $since = ConvertTo-SIDataHealthUtc (Get-SIDataHealthItem $State 'Since')
    if ($st -ne 'Unhealthy') { return [pscustomobject]@{ Held = $false; Overridden = $false; State = $(if ($st) { $st } else { 'Unknown' }); Since = $since; Reason = '' } }
    $ov = @(Get-SIDataHealthActiveOverrides -State $State -Overrides $Overrides | Where-Object { [string]::Equals(([string]$_.Channel).Trim(), $Channel.Trim(), [StringComparison]::OrdinalIgnoreCase) }) | Select-Object -First 1
    if ($ov) {
        return [pscustomobject]@{ Held = $false; Overridden = $true; State = $st; Since = $since
            Reason = ('let through by {0} ({1}): {2}' -f [string]$ov.By, [string]$(if ($ov.Role) { $ov.Role } else { 'SuperAdmin' }), [string]$ov.Reason) }
    }
    [pscustomobject]@{ Held = $true; Overridden = $false; State = $st; Since = $since
        Reason = ('the data health check has found SecurityInsight''s data Unhealthy since {0:yyyy-MM-dd HH:mm} UTC -- nothing is sent from {1} until the data is Healthy again, or a SuperAdmin lets this channel through on Configuration > Connectors > Data-health hold' -f $since, $Channel) }
}

function ConvertTo-SIDataHealthIso {
    param($Value)
    $u = ConvertTo-SIDataHealthUtc $Value
    if ($null -eq $u) { return $null }
    $u.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
}

function New-SIDataHealthWire {
    <#
        PURE. The uplink record kind 'health' (framework §12.11d) -- COUNTS ONLY: no name, id, UPN, host or value of the
        customer's objects; the report key is SecurityInsight's own report name. An IDENTIFIED install only (-Context.Mode
        identified): $null for an anonymous one (a health verdict says whose install it is). At most 50 sources and 200
        reports; over 32 KB the reports are cut to fit and 'truncated' says so.
          -Sources / -Reports  the cycle's results (Name, Sampled, Found|Matched, Missing, FieldMismatches|Extra, Margin, Verdict)
          -State               Step-SIDataHealthState;  -Cycle  @{ Id; StartedUtc; FinishedUtc; Anomalous; Complete }
          -Overrides           the active overrides (Get-SIDataHealthActiveOverrides)
        A source / report that could not be checked is not in the lists (the wire knows ok | anomalous only); the cycle
        carries 'complete' and 'notChecked' (extra fields; Invardia ignores what it does not know).
        3.1.88 -WithCounts (SI_Telemetry_SendHealthCounts, OFF by default -- Test-SIDataHealthSendCountsEnabled): the counts of
        EVERY source and report of the cycle, the contract agreed with Invardia 2026-12-09 (option a):
          cycle.checkedUtc     when the cycle checked (-CheckedUtc, else the cycle's end) -- added to the existing cycle object
          cycle.collectionUtc  the collection the cycle compared (-CollectionUtc), null when not known
          results[]            top level, at most MaxResults: { kind 'source'|'report', name (<= ResultNameMax), sampled, found,
                               missing, allowed (whole numbers >= 0), verdict 'ok'|'anomalous'|'not-checked'|'not-used' } --
                               anomalous first, then not-checked, ok, not-used; sources before reports; 'truncated' when cut
        Without it: the record of before, byte for byte.
    #>
    param([Parameter(Mandatory)]$Context, [Parameter(Mandatory)]$State, [Parameter(Mandatory)]$Cycle,
          [AllowEmptyCollection()][object[]]$Sources = @(), [AllowEmptyCollection()][object[]]$Reports = @(),
          [AllowEmptyCollection()][object[]]$Overrides = @(), [bool]$DataOutHeld, $NowUtc = [datetime]::UtcNow,
          [switch]$WithCounts, $CheckedUtc = $null, $CollectionUtc = $null)
    if ([string]$Context.Mode -ne 'identified') { return $null }
    $w = $script:SIDataHealth
    $num = { param($v) $x = 0L; if ($null -ne $v -and [long]::TryParse([string]$v, [ref]$x) -and $x -ge 0) { $x } else { 0L } }
    $mg = { param($m) [ordered]@{ percent = [double]$m.Percent; minimum = [int]$m.Minimum } }
    $src = @(@($Sources) | Where-Object { $_ -and [string]$_.Verdict -in 'ok', 'anomalous' } | Select-Object -First $w.MaxSources | ForEach-Object {
        [ordered]@{ source = [string]$_.Name; sampled = (& $num $_.Sampled); found = (& $num $_.Found); missing = (& $num $_.Missing)
                    fieldMismatches = (& $num $_.FieldMismatches); drift = (& $num $(if ($_.PSObject.Properties['Drift']) { $_.Drift } else { 0 })); margin = (& $mg $_.Margin); verdict = [string]$_.Verdict } })
    # drift (#747): the part of missing + mismatches / extra explained by a change in the source after the collection (a
    # count; an extra field Invardia ignores until it reads it)
    $rep = @(@($Reports) | Where-Object { $_ -and [string]$_.Verdict -in 'ok', 'anomalous' } | Select-Object -First $w.MaxReports | ForEach-Object {
        [ordered]@{ report = [string]$_.Name; sampled = (& $num $_.Sampled); matched = (& $num $_.Found); missing = (& $num $_.Missing)
                    extra = (& $num $_.FieldMismatches); drift = (& $num $(if ($_.PSObject.Properties['Drift']) { $_.Drift } else { 0 })); margin = (& $mg $_.Margin); verdict = [string]$_.Verdict } })
    $nc = @(@($Sources) + @($Reports) | Where-Object { $_ -and [string]$_.Verdict -eq 'not-checked' }).Count
    $r = [ordered]@{
        schema = 2; kind = 'health'; product = $w.Product; version = [string]$Context.Version
    }
    # Invardia S16: the install's LASTING id (SI-InstallId; Context.LastingInstallId) -- this record is identified only, so
    # never the anonymous id; none = no field
    $lid = if ($Context.PSObject.Properties['LastingInstallId'] -and (Get-Command -Name ConvertTo-SIInvardiaInstallId -ErrorAction SilentlyContinue)) { ConvertTo-SIInvardiaInstallId ([string]$Context.LastingInstallId) } else { '' }
    if ($lid) { $r.installId = $lid }
    if ("$($Context.TenantId)".Trim()) { $r.tenantId = [string]$Context.TenantId }
    $r.sentUtc = ConvertTo-SIDataHealthIso $NowUtc
    $r.state = [string]$State.State
    $r.since = ConvertTo-SIDataHealthIso $State.Since
    $r.cycle = [ordered]@{ id = [string]$Cycle.Id; startedUtc = (ConvertTo-SIDataHealthIso $Cycle.StartedUtc); finishedUtc = (ConvertTo-SIDataHealthIso $Cycle.FinishedUtc)
                           anomalous = [bool]$Cycle.Anomalous; consecutiveAnomalous = [int]$State.ConsecutiveAnomalous; complete = [bool]$Cycle.Complete; notChecked = [int]$nc }
    $r.sources = $src
    $r.reports = $rep
    $cut = $false
    if ($WithCounts) {
        # 3.1.88 the counts contract: two keys in the existing cycle object, results[] at the top level
        $chk = ConvertTo-SIDataHealthIso $(if ($null -ne $CheckedUtc) { $CheckedUtc } else { $Cycle.FinishedUtc })
        $r.cycle['checkedUtc'] = $chk
        $r.cycle['collectionUtc'] = $(if ($null -ne $CollectionUtc) { ConvertTo-SIDataHealthIso $CollectionUtc } else { $null })
        $res = @(Get-SIDataHealthWireResults -Sources $Sources -Reports $Reports)
        if ($res.Count -gt [int]$w.MaxResults) { $res = @($res | Select-Object -First ([int]$w.MaxResults)); $cut = $true }
        $r.results = [object[]]$res
    }
    $r.dataOut = [ordered]@{ held = [bool]$DataOutHeld
        overrides = @(@($Overrides) | Where-Object { $_ } | ForEach-Object {
            # the channel is SecurityInsight's connector name (the customer's name for a database connector is shortened
            # to its kind -- a name can say whose system it is)
            [ordered]@{ channel = (ConvertTo-SIDataHealthWireChannel ([string]$_.Channel)); byRole = $(if ("$($_.Role)".Trim()) { [string]$_.Role } else { 'SuperAdmin' })
                        sinceUtc = (ConvertTo-SIDataHealthIso $_.SinceUtc); reason = (ConvertTo-SIDataHealthWireReason ([string]$_.Reason)) } }) }
    if ($cut) { $r.truncated = $true }
    # the size limit (32 KB, results[] counted in it): cut -- with the counts -- results[] FIRST, from its end (not-used, then
    # ok, then not-checked go before an anomalous one; Invardia 2026-12-09), then reports, then sources, until the record fits,
    # and say so ('truncated')
    $json = ConvertTo-Json -InputObject $r -Depth 8 -Compress
    while ([Text.Encoding]::UTF8.GetByteCount($json) -gt $w.MaxWireBytes -and (@($r.reports).Count -gt 0 -or @($r.sources).Count -gt 0 -or ($r.Contains('results') -and @($r.results).Count -gt 0))) {
        if ($r.Contains('results') -and @($r.results).Count -gt 0) { $r.results = [object[]]@($r.results | Select-Object -First ([Math]::Max(0, @($r.results).Count - 5))) }
        elseif (@($r.reports).Count -gt 0) { $r.reports = @($r.reports | Select-Object -First ([Math]::Max(0, @($r.reports).Count - 10))) }
        else { $r.sources = @($r.sources | Select-Object -First ([Math]::Max(0, @($r.sources).Count - 5))) }
        $r.truncated = $true
        $json = ConvertTo-Json -InputObject $r -Depth 8 -Compress
    }
    [pscustomobject]$r
}

function Get-SIDataHealthWireResults {
    <#
        PURE. 3.1.88 results[] of the health record: EVERY source and report of the cycle (ok, anomalous, not-checked,
        not-used) as { kind, name, sampled, found, missing, allowed, verdict } -- counts only, whole numbers >= 0 (a missing
        or bad count = 0), the name cut to ResultNameMax characters. Ordered: anomalous, not-checked, ok, not-used; sources
        before reports; the cycle's own order within. A verdict outside the four is left out. Not capped here (the caller is).
    #>
    param([AllowEmptyCollection()][object[]]$Sources = @(), [AllowEmptyCollection()][object[]]$Reports = @())
    $w = $script:SIDataHealth
    $num = { param($v) $x = 0L; if ($null -ne $v -and [long]::TryParse([string]$v, [ref]$x) -and $x -ge 0) { $x } else { 0L } }
    $rank = @{}; $i = 0; foreach ($v in @($w.ResultVerdicts)) { $rank[$v] = $i; $i++ }
    $all = New-Object System.Collections.Generic.List[object]
    $seq = 0
    foreach ($pair in @(@('source', @($Sources)), @('report', @($Reports)))) {
        foreach ($x in @($pair[1])) {
            if ($null -eq $x) { continue }
            $v = [string]$x.Verdict
            if (-not $rank.ContainsKey($v)) { continue }
            $nm = [string]$x.Name
            if ($nm.Length -gt [int]$w.ResultNameMax) { $nm = $nm.Substring(0, [int]$w.ResultNameMax) }
            $all.Add([pscustomobject]@{ V = [int]$rank[$v]; K = $(if ($pair[0] -eq 'source') { 0 } else { 1 }); S = $seq
                Item = [ordered]@{ kind = [string]$pair[0]; name = $nm; sampled = (& $num $x.Sampled); found = (& $num $x.Found); missing = (& $num $x.Missing)
                                   allowed = (& $num $(if ($x.PSObject.Properties['Allowed']) { $x.Allowed } else { $null })); verdict = $v } })
            $seq++
        }
    }
    @($all | Sort-Object V, K, S | ForEach-Object { $_.Item })
}

function Test-SIDataHealthSendCountsEnabled {
    <#
        PURE. 3.1.88: does the health record carry the counts (cycle.checkedUtc / collectionUtc, results[])? The setting
        SI_Telemetry_SendHealthCounts, else the job variable SI_TELEMETRY_SENDHEALTHCOUNTS: 'true' / '1' / 'on' / 'yes' = on;
        'false' / '0' / 'off' / 'no' = off; anything else = the default, ON (SendCountsOn) since Invardia's intake
        takes them.
    #>
    param([AllowNull()]$Value = $global:SI_Telemetry_SendHealthCounts, [AllowNull()][AllowEmptyString()][string]$EnvValue = $env:SI_TELEMETRY_SENDHEALTHCOUNTS)
    foreach ($v in @($Value, $EnvValue)) {
        if ($null -eq $v) { continue }
        if ($v -is [bool]) { return $v }
        $s = ([string]$v).Trim().Trim('$').ToLowerInvariant()
        if ($s -in @('true', '1', 'on', 'yes')) { return $true }
        if ($s -in @('false', '0', 'off', 'no')) { return $false }
    }
    [bool]$script:SIDataHealth.SendCountsOn
}

function ConvertTo-SIDataHealthWireChannel {
    <# PURE. A channel name as it may leave the install: SecurityInsight's own connector names as they are; anything else
       (a name the customer gave a connector) becomes 'connector'. #>
    param([AllowNull()][AllowEmptyString()][string]$Channel)
    $c = "$Channel".Trim().ToLowerInvariant()
    if ($c -in (Get-SIDataHealthKnownChannels)) { return $c }
    'connector'
}

function ConvertTo-SIDataHealthWireReason {
    <# PURE. An override's reason on the wire: no reason text leaves the install (it may name people or systems) -- only
       whether one was given. #>
    param([AllowNull()][AllowEmptyString()][string]$Reason)
    if ("$Reason".Trim()) { 'given' } else { '' }
}

function Get-SIDataHealthKnownChannels {
    <# PURE. SecurityInsight's own data-out channel names (connectors whose name SecurityInsight gives). #>
    @('servicenow-cmdb', 'cmdb-sql', 'asset-tagging', 'servicenow', 'sql', 'rest', 'asset-vulnerabilities',
      'data-out-excel-ci', 'data-out-excel-findings-detailed', 'data-out-excel-findings-summary', 'data-out-excel-records',
      'data-out-servicenow-ci', 'data-out-servicenow-vulnerable-item')
}

function Test-SIDataHealthSendEnabled {
    <#
        PURE. Does the health record go to Invardia? framework §12.22: a new uplink kind is used only after Invardia confirmed
        it through one ring 0 call, and has a switch that turns it off without a release. SI_Telemetry_SendHealth (or the
        environment variable SI_TELEMETRY_SENDHEALTH). ON by default since Invardia's intake for 'health' is live (accepted since
        2026-10-15, confirmed 2026-10-18 for CR2): an install sends unless the setting or the variable turns it off.
    #>
    param([AllowNull()]$Value = $global:SI_Telemetry_SendHealth, [AllowNull()][AllowEmptyString()][string]$EnvValue = $env:SI_TELEMETRY_SENDHEALTH)
    foreach ($v in @($Value, $EnvValue)) {
        if ($null -eq $v) { continue }
        if ($v -is [bool]) { return $v }
        $s = ([string]$v).Trim().Trim('$').ToLowerInvariant()
        if (-not $s) { continue }
        return ($s -in @('true', '1', 'on', 'yes', 'enabled'))
    }
    $true
}

function Get-SIDataHealthSendSkipReason {
    <#
        PURE. Why the health record for Invardia is NOT sent this time, as ONE plain line -- or '' when it is sent (an
        identified context, the switch on, telemetry on, not a dry run). A step that does not happen says so: a record that
        silently stayed home was the first live run's finding (2026-10-15). -Context: Get-SITelemetryContext (its Mode and
        AnonymousReason); -ContextError: why the context could not be built.
    #>
    param([bool]$SendEnabled, [bool]$TelemetryEnabled = $true, [switch]$DryRun, [AllowNull()]$Context, [AllowNull()][AllowEmptyString()][string]$ContextError)
    $p = 'The health record for Invardia is not sent: '
    if ($DryRun) { return $p + 'this is a dry run.' }
    if (-not $SendEnabled) { return $p + 'it is switched off (SI_Telemetry_SendHealth).' }
    if (-not $TelemetryEnabled) { return $p + 'telemetry to Invardia is switched off for this install (SI_Telemetry_Enabled).' }
    if ("$ContextError".Trim()) { return $p + ('what this install reports as could not be read ({0}).' -f "$ContextError".Trim()) }
    if ($null -eq $Context) { return $p + 'what this install reports as could not be read.' }
    if ([string]$Context.Mode -ne 'identified') {
        $why = ''; if ($Context.PSObject.Properties['AnonymousReason']) { $why = "$($Context.AnonymousReason)".Trim() }
        return $p + ('this install reports to Invardia without its identity (anonymously), and only an identified install sends one{0}.' -f $(if ($why) { ' -- ' + $why } else { '' }))
    }
    ''
}

function Format-SIDataHealthCoverage {
    <#
        PURE. What the cycle could NOT check, for the line next to the state -- '' when every source and report it uses was
        checked, else e.g. '4 of 6 sources not checked'. A source not used here ('not-used') is not counted either way. The
        state stays what the state rule says (Step-SIDataHealthState); this only makes sure a Healthy that rests on part of
        the sources never reads as a bare Healthy.
    #>
    param([AllowEmptyCollection()][object[]]$Results = @())
    $used = @(@($Results) | Where-Object { $_ -and [string]$_.Verdict -ne 'not-used' })
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($k in @(@('source', 'source', 'sources'), @('report', 'report', 'reports'))) {
        $all = @($used | Where-Object { [string]$_.Kind -eq $k[0] })
        $nc = @($all | Where-Object { [string]$_.Verdict -eq 'not-checked' })
        if ($nc.Count) { $parts.Add(('{0} of {1} {2} not checked' -f $nc.Count, $all.Count, $(if ($all.Count -eq 1) { $k[1] } else { $k[2] }))) }
    }
    ($parts.ToArray() -join ', ')
}

function Test-SIDataHealthEnabled {
    <# PURE. Is the daily check on? SI_DataHealth_Enabled, default ON (it only reads). #>
    param([AllowNull()]$Value = $global:SI_DataHealth_Enabled)
    if ($null -eq $Value) { return $true }
    if ($Value -is [bool]) { return $Value }
    $s = ([string]$Value).Trim().Trim('$').ToLowerInvariant()
    if (-not $s) { return $true }
    -not ($s -in @('false', '0', 'off', 'no', 'disabled'))
}
