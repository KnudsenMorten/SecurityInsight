#Requires -Version 5.1
<#
    The next start of a job's timer (a 5-field cron in UTC). One reader for the heartbeat (SI-HeartbeatFields.ps1: the next update) and the
    index build job (engine\pro-settings\SI-ProPartitionMove.ps1: does a rebuild fit before the updater's next start). Pure. PS 5.1 and 7.
#>

function Get-SIHeartbeatCronNext {
    <#
        PURE. The next time a 5-field cron (UTC: minute hour day-of-month month day-of-week; * , - / supported) fires after
        -NowUtc, within 8 days; $null when it cannot be read.
    #>
    param([AllowEmptyString()][string]$Cron, [Parameter(Mandatory)][datetime]$NowUtc)
    try {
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
        $n = [datetime]::SpecifyKind($NowUtc.ToUniversalTime(), 'Utc')
        $start = $n.AddSeconds(-$n.Second).AddMilliseconds(-$n.Millisecond).AddMinutes(1)
        for ($d = 0; $d -le 8; $d++) {
            $day = $start.Date.AddDays($d)
            if ($mon -notcontains $day.Month) { continue }
            $domOk = $dom -contains $day.Day; $dowOk = $dow -contains [int]$day.DayOfWeek
            $ok = if ($domAny -and $dowAny) { $true } elseif ($domAny) { $dowOk } elseif ($dowAny) { $domOk } else { $domOk -or $dowOk }
            if (-not $ok) { continue }
            foreach ($h in $hr) { foreach ($m in $min) {
                $t = $day.AddHours($h).AddMinutes($m)
                if ($t -ge $start) { return [datetime]::SpecifyKind($t, 'Utc') }
            } }
        }
        $null
    } catch { $null }
}
