<#
    AZURE SOMETIMES REFUSES A TABLE FOR A WHILE (seen 2026-12-31: 45 minutes). Every question to the asset table, also a plain count, was answered
    with 400 "Failed to resolve scalar expression named '<a column nobody asked for>'": the service had not finished taking a new column. All reports
    that read the table then ended not complete. So: before the reports start the table is asked for its count. Refused in that way = asked again every
    few minutes, at most one hour, and the page says that it waits. Then the run goes on, whatever the answer: a report that can't be read keeps its
    last complete result.
    No module, PS 5.1 and 7. NO EMOJI IN THIS FILE.
#>

function Test-RATableRefused {
    <# PURE. Is this the answer of a table that the service can't read now? Only for a question that names no column. A table that isn't there yet
       (a new installation) and a service that is busy or doesn't answer are not: the reports have their own way for those. #>
    param([AllowNull()][AllowEmptyString()][string]$ErrorText)
    [bool]($ErrorText -match 'Failed to resolve scalar expression|Failed to resolve column')
}

function Wait-RATableReady {
    <#
        -Ask: asks the count of the table and throws when refused. -Say { param($Level, $Text) }: the log. -Show { param($Text) }: the page.
        Returns @{ Ready; Waited (seconds); Asked; Error }. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)][scriptblock]$Ask, [scriptblock]$Say = { }, [scriptblock]$Show = { }, [scriptblock]$Sleep,
          [int]$EverySeconds = 180, [int]$MaxSeconds = 3600)
    if (-not $Sleep) { $Sleep = { param($s) Start-Sleep -Seconds $s } }
    $r = @{ Ready = $true; Waited = 0; Asked = 0; Error = '' }; $refused = $false
    # both are counted: the time by the clock, as a question can take long itself, and the waits
    $clock = [System.Diagnostics.Stopwatch]::StartNew()
    while ($true) {
        $r.Asked++; $r.Error = ''
        try { $null = & $Ask } catch { $r.Error = ('{0} {1}' -f $_.Exception.Message, $(if ($_.ErrorDetails) { $_.ErrorDetails.Message })).Trim() }
        # once refused, only an answer says that the table can be read again: another error (busy, no answer in time) does not
        if (Test-RATableRefused -ErrorText $r.Error) { $refused = $true }
        $r.Ready = -not $r.Error -or -not $refused
        if ($r.Ready -or [Math]::Max($r.Waited, $clock.Elapsed.TotalSeconds) + $EverySeconds -gt $MaxSeconds) { break }
        if ($r.Asked -eq 1) { try { & $Say 'WARN' ('Azure refuses the table {0} for now, also for a plain count. The reports wait for it, at most {1} minutes.' -f $Table, [int]($MaxSeconds / 60)) } catch { } }
        try { & $Show ('waiting for Azure: the table {0} can not be read now ({1} min so far)' -f $Table, [int][Math]::Floor($r.Waited / 60)) } catch { }
        & $Sleep $EverySeconds
        $r.Waited += $EverySeconds
    }
    if ($r.Ready -and $r.Waited) { try { & $Say 'INFO' ('Azure reads the table {0} again, after {1} minutes. The reports start.' -f $Table, [int]($r.Waited / 60)) } catch { } }
    if (-not $r.Ready) { try { & $Say 'WARN' (Format-RATableRefusedText -Table $Table -Seconds $r.Waited) } catch { } }
    [pscustomobject]$r
}

function Format-RATableRefusedText {
    <# PURE. The one sentence of a run that waited in vain (Get-SIOwnWarningPatternsState TableRefused finds it: si-la-1704). #>
    param([Parameter(Mandatory)][string]$Table, [int]$Seconds)
    'Azure refused the table {0} for {1} minutes. The reports that read it keep their last complete result; the others are done as usual.' -f $Table, [int]($Seconds / 60)
}
