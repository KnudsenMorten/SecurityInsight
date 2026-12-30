#Requires -Version 5.1
<#
    The next start of a job's timer (a 5-field cron in UTC). One reader for the heartbeat (SI-HeartbeatFields.ps1: the next update) and the
    index build job (engine\pro-settings\SI-ProPartitionMove.ps1: does a rebuild fit before the updater's next start). Pure. PS 5.1 and 7.
#>

function ConvertFrom-SIHeartbeatCron {
    <#
        PURE. A 5-field cron as the values it fires at: @{ Minutes; Hours; Days; Months; WeekDays (0 = Sunday); DayAny; WeekDayAny }.
        $null when it does not have five fields; throws on a field that cannot be read.
    #>
    param([AllowEmptyString()][string]$Cron)
    $f = @("$Cron".Trim() -split '\s+')
    if ($f.Count -ne 5) { return $null }
    $expand = { param([string]$spec, [int]$lo, [int]$hi)
        $set = New-Object System.Collections.Generic.HashSet[int]
        foreach ($part in $spec.Split(',')) {
            $step = 1; $range = $part
            if ($part -match '^(.+)/(\d+)$') { $range = $Matches[1]; $step = [int]$Matches[2]; if ($step -lt 1) { throw 'step' } }
            if ($range -eq '*') { $a = $lo; $b = $hi } elseif ($range -match '^(\d+)-(\d+)$') { $a = [int]$Matches[1]; $b = [int]$Matches[2] } elseif ($range -match '^\d+$') { $a = [int]$range; $b = $(if ($part -match '/') { $hi } else { $a }) } else { throw 'field' }
            for ($v = $a; $v -le $b; $v += $step) { if ($v -ge $lo -and $v -le $hi) { [void]$set.Add($v) } }
        }
        , @($set | Sort-Object) }
    $min = & $expand $f[0] 0 59; $hr = & $expand $f[1] 0 23; $dom = & $expand $f[2] 1 31; $mon = & $expand $f[3] 1 12; $dow = @((& $expand $f[4] 0 7) | ForEach-Object { $_ % 7 } | Select-Object -Unique)
    $domAny = ($f[2] -eq '*'); $dowAny = ($f[4] -eq '*')
    [pscustomobject]@{ Minutes = $min; Hours = $hr; Days = $dom; Months = $mon; WeekDays = $dow; DayAny = $domAny; WeekDayAny = $dowAny }
}

function Test-SIHeartbeatCronDay {
    <# PURE. Does the cron -Set (ConvertFrom-SIHeartbeatCron) fire on -Day? #>
    param([Parameter(Mandatory)]$Set, [Parameter(Mandatory)][datetime]$Day)
    if ($Set.Months -notcontains $Day.Month) { return $false }
    $domOk = $Set.Days -contains $Day.Day; $dowOk = $Set.WeekDays -contains [int]$Day.DayOfWeek
    if ($Set.DayAny -and $Set.WeekDayAny) { $true } elseif ($Set.DayAny) { $dowOk } elseif ($Set.WeekDayAny) { $domOk } else { $domOk -or $dowOk }
}

function Get-SIHeartbeatCronRunsPerDay {
    <#
        PURE. How many times a day a 5-field cron starts its job: the starts of a whole year by the day, rounded down -- so 0 is less
        than once a day (once a week, weekdays only). $null when it cannot be read or never fires.
    #>
    param([AllowEmptyString()][string]$Cron)
    try {
        $s = ConvertFrom-SIHeartbeatCron -Cron $Cron
        if ($null -eq $s) { return $null }
        $days = 0; $d = [datetime]'2027-01-01'
        for ($i = 0; $i -lt 365; $i++) { if (Test-SIHeartbeatCronDay -Set $s -Day $d.AddDays($i)) { $days++ } }
        $starts = [long]@($s.Minutes).Count * @($s.Hours).Count * $days
        if ($starts -le 0) { return $null }
        [long][Math]::Floor($starts / 365)
    } catch { $null }
}

function Get-SIHeartbeatCronNext {
    <#
        PURE. The next time a 5-field cron (UTC: minute hour day-of-month month day-of-week; * , - / supported) fires after
        -NowUtc, within 8 days; $null when it cannot be read.
    #>
    param([AllowEmptyString()][string]$Cron, [Parameter(Mandatory)][datetime]$NowUtc)
    try {
        $s = ConvertFrom-SIHeartbeatCron -Cron $Cron
        if ($null -eq $s) { return $null }
        $n = [datetime]::SpecifyKind($NowUtc.ToUniversalTime(), 'Utc')
        $start = $n.AddSeconds(-$n.Second).AddMilliseconds(-$n.Millisecond).AddMinutes(1)
        for ($d = 0; $d -le 8; $d++) {
            $day = $start.Date.AddDays($d)
            if (-not (Test-SIHeartbeatCronDay -Set $s -Day $day)) { continue }
            foreach ($h in $s.Hours) { foreach ($m in $s.Minutes) {
                $t = $day.AddHours($h).AddMinutes($m)
                if ($t -ge $start) { return [datetime]::SpecifyKind($t, 'Utc') }
            } }
        }
        $null
    } catch { $null }
}
