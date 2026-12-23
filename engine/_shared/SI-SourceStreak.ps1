#Requires -Version 5.1
<#
    SecurityInsight -- HOW MANY COLLECTIONS IN A ROW A DISCOVERY SOURCE DID NOT COMPLETE (3.1.83, Invardia ruling R2).

    A discovery source that throws part-way marks the collection's pulls not complete (Invoke-Discover.ps1): nothing it did
    not reach is read as removed, and the run's code is si-col-0507 (held-last-good -- information only at Invardia). The
    same source failing collection after collection is a real problem: from the hold list's escalateAfterDetailedRuns (3)
    collections in a row the code is si-col-0508 (held-too-long, a fix request), and every item carries HeldRuns. Invardia
    does not count runs -- SecurityInsight does, here.

    WHERE IT IS KEPT: as the report holds keep theirs, in the Pro database -- one cfg.InstallState row per engine,
    'SourceStreak:<engine>' (identity and endpoint collect at the same time; one row each, so neither overwrites the other),
    on the connection the run already has ($global:SI_ProSettingsStore; the engine role holds SELECT / INSERT / UPDATE on
    cfg.InstallState, SI-EngineGrants.ps1 -- the TenantSize mark's way, SI-TenantSizeMark.ps1). No new right.
    The value is compact JSON: {"<source>":{"runs":n,"since":"<utc>"}}. A source that completes is taken out (the count
    starts again); a source not read this run is kept as it was. Without the database open in the run: the count is not known
    (each item HeldRuns 1, never escalated) and nothing is written.
    NEVER throws to the collection. PS 5.1 + 7.
#>

$script:SISourceStreakPrefix = 'SourceStreak:'

function Get-SISourceStreakName {
    <# PURE. The cfg.InstallState name of an engine's source counts (at most 64 characters). #>
    param([Parameter(Mandatory)][string]$Engine)
    $n = $script:SISourceStreakPrefix + ("$Engine".Trim().ToLowerInvariant() -replace '[^a-z0-9-]', '')
    if ($n.Length -gt 64) { $n = $n.Substring(0, 64) }
    $n
}

function ConvertFrom-SISourceStreakValue {
    <# PURE. The stored JSON -> hashtable source -> @{ Runs; Since }. Anything unreadable = empty (the counts start again). #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $h = @{}
    if ([string]::IsNullOrWhiteSpace($Value)) { return $h }
    try {
        $o = $Value | ConvertFrom-Json -ErrorAction Stop
        foreach ($p in @($o.PSObject.Properties)) {
            $n = 0
            if ($p.Value -and $p.Value.PSObject.Properties['runs'] -and [int]::TryParse("$($p.Value.runs)", [ref]$n) -and $n -ge 1) {
                $since = ''
                $m = [regex]::Match($Value, ('"{0}"\s*:\s*\{{[^}}]*"since"\s*:\s*"([^"]*)"' -f [regex]::Escape([string]$p.Name)))
                if ($m.Success) { $since = $m.Groups[1].Value }
                $h[[string]$p.Name] = @{ Runs = $n; Since = $since }
            }
        }
    } catch { return @{} }
    $h
}

function ConvertTo-SISourceStreakValue {
    <# PURE. hashtable source -> @{ Runs; Since } -> compact JSON (sorted by source, so the same counts write the same text). #>
    param([hashtable]$State)
    $o = [ordered]@{}
    foreach ($k in @($State.Keys | Sort-Object)) { $o[[string]$k] = [ordered]@{ runs = [int]$State[$k].Runs; since = [string]$State[$k].Since } }
    ConvertTo-Json -InputObject $o -Compress -Depth 4
}

function Update-SISourceStreakState {
    <#
        PURE. The counts after this collection: a source in -Incomplete -> its count + 1 (1 when it had none; Since = -NowUtc
        then); a source in -Complete -> taken out (it completed: the count starts again); any other kept as it was.
        Returns @{ State; Holds = @(@{ Source; HeldRuns; Since }) } -- Holds: the sources of -Incomplete, in their order.
    #>
    param([hashtable]$Previous = @{}, [string[]]$Incomplete = @(), [string[]]$Complete = @(), $NowUtc)
    $now = if ($NowUtc) { ([datetime]$NowUtc).ToUniversalTime() } else { [datetime]::UtcNow }
    $nowText = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $s = @{}
    if ($Previous) { foreach ($k in @($Previous.Keys)) { $s[[string]$k] = @{ Runs = [int]$Previous[$k].Runs; Since = [string]$Previous[$k].Since } } }
    foreach ($c in @($Complete | Where-Object { "$_".Trim() })) { if ($s.ContainsKey([string]$c)) { $s.Remove([string]$c) } }
    $holds = New-Object System.Collections.Generic.List[object]
    foreach ($i in @($Incomplete | Where-Object { "$_".Trim() } | Select-Object -Unique)) {
        $k = [string]$i
        if ($s.ContainsKey($k)) { $s[$k].Runs = [int]$s[$k].Runs + 1 } else { $s[$k] = @{ Runs = 1; Since = $nowText } }
        $holds.Add([pscustomobject]@{ Source = $k; HeldRuns = [int]$s[$k].Runs; Since = [string]$s[$k].Since })
    }
    [pscustomobject]@{ State = $s; Holds = $holds.ToArray() }
}

function Get-SISourceStreakSaveSql {
    <# The ONE statement that writes an engine's counts (insert or update), in one transaction under an update lock. #>
    @'
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    SET XACT_ABORT ON;
    BEGIN TRAN;
    IF NOT EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = @Name)
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (@Name, @Value, NULL, @By);
    ELSE
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = @Name;
    COMMIT;
END
'@
}

function Get-SISourceStreakReadSql { "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = @Name;" }

function Invoke-SISourceStreakUpdate {
    <#
        After a collection's sources have read: the counts read, moved on (Update-SISourceStreakState) and written back.
        -Store: the run's Pro database store (.Invoke sql params mode; default $global:SI_ProSettingsStore). Seams (tests):
        -Read { param($Name) } -> the stored value, -Write { param($Name, $Value) }. Sets $global:SI_SourceHolds (what the
        run's uplink record reads: @(@{ Source; HeldRuns; Since; Known })) and returns it. Without a store (Community) or
        when the read fails, every hold is HeldRuns 1, Known $false -- never escalated on a guess. NEVER throws.
    #>
    param([Parameter(Mandatory)][string]$Engine, [string[]]$Incomplete = @(), [string[]]$Complete = @(), $Store,
          [scriptblock]$Read, [scriptblock]$Write, $NowUtc, [scriptblock]$Log)
    $global:SI_SourceHolds = $null
    $name = Get-SISourceStreakName -Engine $Engine
    if (-not $Store) { $Store = $global:SI_ProSettingsStore }
    $say = { param($m) try { if ($Log) { & $Log $m } else { Write-Host (' [INFO] ' + $m) } } catch { } }
    $unknown = { @(@($Incomplete | Where-Object { "$_".Trim() } | Select-Object -Unique) | ForEach-Object { [pscustomobject]@{ Source = [string]$_; HeldRuns = 1; Since = ''; Known = $false } }) }
    $holds = @()
    try {
        if (-not $Read -and -not $Store) {
            $holds = @(& $unknown)
        } else {
            $raw = $null
            if ($Read) { $raw = & $Read $name }
            else {
                $rows = @(& $Store.Invoke (Get-SISourceStreakReadSql) @{ Name = $name } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                if ($rows.Count) { $r0 = $rows[0]; $raw = if ($r0 -is [System.Collections.IDictionary]) { $r0['Value'] } elseif ($r0.PSObject.Properties['Value']) { $r0.Value } else { [string]$r0 } }
            }
            $prev = ConvertFrom-SISourceStreakValue -Value ([string]$raw)
            $u = Update-SISourceStreakState -Previous $prev -Incomplete $Incomplete -Complete $Complete -NowUtc $NowUtc
            $value = ConvertTo-SISourceStreakValue -State $u.State
            $written = $true
            try {
                if ($Write) { $null = & $Write $name $value }
                else { $null = & $Store.Invoke (Get-SISourceStreakSaveSql) ([ordered]@{ Name = $name; Value = $value; By = 'si-engine (discovery sources)' }) 'nonquery' }
            } catch { $written = $false; & $say ('the discovery sources'' run count could not be recorded ({0}) -- this run''s count stands, the next run counts from what is recorded' -f (("$($_.Exception.Message)" -replace '\s+', ' ').Trim())) }
            $holds = @($u.Holds | ForEach-Object { [pscustomobject]@{ Source = $_.Source; HeldRuns = [int]$_.HeldRuns; Since = $_.Since; Known = $true } })
            foreach ($h in $holds) { & $say ("discovery source '{0}' did not complete in {1} collection(s) in a row" -f $h.Source, $h.HeldRuns) }
            $null = $written
        }
    } catch {
        & $say ('the discovery sources'' run count could not be read ({0}) -- each source that did not complete counts as once' -f (("$($_.Exception.Message)" -replace '\s+', ' ').Trim()))
        $holds = @(& $unknown)
    }
    $global:SI_SourceHolds = $holds
    , $holds
}
