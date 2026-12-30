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

#  A SOURCE THAT SUDDENLY GIVES NOTHING (owner 2026-12-29, "never on incomplete data"): what each source gave at its last
#  collection with rows is kept beside the counts above, in 'SourceRows:<engine>': {"<source>":{"rows":n,"at":"<utc>","zeroSince":"<utc>","zeroCounted":"<utc>","scopes":n}}.
#  A source with rows then and none now is NOT read whole -- it holds until it gives rows again, until the source's OWN count
#  said 0 in two collections in a row (zeroCounted: the first of them), or until a person switches the provider off in the
#  collection scope ("we no longer use it") or accepts it on the Guards page. A source that never had a row holds nothing.
#  scopes / subs: how many and which subscriptions Azure could be read in -- with one of them missing now its count proves nothing,
#  unless Azure itself says that the subscription is disabled or deleted (Resolve-SISourceScopes).
#  subs[id].missing: since when a subscription can't be read any more. What we have of it stays as it is, and only that (Get-SIMissingSubscriptionSql).
$script:SIDiscoverySourceProvider = @{ MDE = 'mde'; Entra = 'entra'; EntraUsers = 'entra'; EntraServicePrincipals = 'entra'; ARG = 'azure'; AzureResources = 'azure'
                                       ExposureGraph = 'eg'; EndpointEG = 'eg'; AdComputersEG = 'eg'; ExposureGraphPeople = 'eg'; Shodan = 'shodan' }

function Get-SIDiscoverySourceProvider {
    <# PURE. The provider (as the collection scope names it) a discovery source reads; '' when it is not one. #>
    param([Parameter(Mandatory)][string]$Source)
    [string]$script:SIDiscoverySourceProvider[$Source]
}

function Add-SIDiscoveryNotWhole {
    <# A source that keeps what it read but did not read everything says so here: the run is then not complete, with the reason
       (Invoke-Discover.ps1 takes the notes of each source). #>
    param([Parameter(Mandatory)][string]$Text)
    if ($null -ne $global:SI_DiscoveryNotWhole) { $t = ($Text -replace '\s+', ' ').Trim(); if ($t.Length -gt 600) { $t = $t.Substring(0, 600) + ' ...' }; $global:SI_DiscoveryNotWhole.Add($t) }
}

function Set-SIDiscoverySourceCount {
    <# A source that counts for itself says here what it counted beside what was read (Invoke-Discover.ps1 takes it per source).
       -Count $null = it gave no count, then nothing is kept. -Scopes: in how many places it could be read at that moment
       (subscriptions); $null = not known. -ScopeStates: which ones (id -> @{ State; Name }), $null = not known. A read short of the
       count is not whole, and that is said. #>
    param([long]$Read, [AllowNull()]$Count, [AllowNull()]$Scopes, [AllowNull()]$ScopeStates)
    if ($null -eq $Count) { return }
    $c = [long]$Count
    if (($c - $Read) -gt [Math]::Max(10L, [long]([long]$c * 0.01))) { Add-SIDiscoveryNotWhole -Text ('{0:N0} read, and the source itself counts {1:N0}' -f $Read, $c) }
    $global:SI_DiscoverySourceCount = [pscustomobject]@{ Read = $Read; Count = $c; Scopes = $Scopes; ScopeStates = $ScopeStates }
}

function Get-SISubscriptionStateNow {
    <# What Azure says of ONE subscription that is not in the list any more: its state (Enabled, Disabled, Deleted ...), 'NotFound', or
       '' = no answer or no access. Never throws. #>
    param([Parameter(Mandatory)][string]$SubscriptionId)
    try {
        $r = Invoke-SIAzRestRequest -Method GET -Uri ('https://management.azure.com/subscriptions/{0}?api-version=2022-12-01' -f $SubscriptionId) -AllowNotFound -MaxAttempts 2 -TimeoutSec 30 -What 'the state of a subscription'
        if ($null -eq $r) { return 'NotFound' }
        return [string]($r.Content | ConvertFrom-Json -ErrorAction Stop).state
    } catch { return '' }
}

function Resolve-SISourceScopes {
    <# CAN THIS SOURCE BE READ IN EVERY SUBSCRIPTION WHERE IT COULD BE READ BEFORE? -Before: what was kept of this source (Scopes =
       how many, Subs = which ones; $null = nothing); -CanRead / -Now: how many and which now ($null = which ones is not known, then
       only the numbers are compared). A subscription that is missing is asked for at Azure (-Ask, a seam for tests):
         gone    Azure says Disabled or Deleted, or it does not find one that was disabled when it was last seen (Azure deletes no
                 subscription that was not disabled first). That is an answer: it is left out from now on.
         missing everything else. "Not found" by itself is what Azure also says when a right is gone, so it proves nothing.
       Returns @{ Enough; Most; Subs (what to keep; $null = keep what there was; a missing one carries Missing = since when); Gone;
       Missing (texts with the name and the id); MissingIds }. #>
    param([AllowNull()]$Before, [long]$CanRead, [AllowNull()]$Now, [scriptblock]$Ask)
    $today = [datetime]::UtcNow.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    if ($null -eq $Now -and $CanRead -eq 0) { $Now = @{} }   # (not one can be read any more: then it is known which ones)
    if (-not $Ask) { $Ask = { param($Id) Get-SISubscriptionStateNow -SubscriptionId $Id } }
    $most = 0L; $kept = $null
    if ($Before) { $most = [long]$Before.Scopes; if ($Before.Subs -and $Before.Subs.Count) { $kept = $Before.Subs } }
    $gone = [System.Collections.Generic.List[string]]::new(); $missing = [System.Collections.Generic.List[string]]::new(); $ids = [System.Collections.Generic.List[string]]::new()
    if ($null -eq $Now -or -not $kept) {
        $enough = ($CanRead -ge 1 -and $CanRead -ge $most)
        return [pscustomobject]@{ Enough = $enough; Most = [Math]::Max($most, $CanRead); Subs = $(if ($enough) { $Now } else { $null }); Gone = $gone.ToArray(); Missing = $missing.ToArray(); MissingIds = $ids.ToArray() }
    }
    $subs = @{}; foreach ($id in @($Now.Keys)) { $subs[$id] = $Now[$id] }
    $asked = 0
    foreach ($id in @($kept.Keys | Sort-Object)) {
        if ($subs.ContainsKey($id)) { continue }
        $last = [string]$kept[$id].State; $text = ('{0} ({1})' -f $(if ($kept[$id].Name) { [string]$kept[$id].Name } else { 'subscription' }), $id)
        $says = ''; if ($asked -lt 50) { $asked++; $says = [string](& $Ask $id) }   # (more than 50 at once is never a clean-up: they stay missing)
        if ($says -in 'Disabled', 'Deleted' -or ($says -eq 'NotFound' -and $last -in 'Disabled', 'Deleted')) { $gone.Add($text); continue }
        $missing.Add($text); $ids.Add([string]$id)
        $subs[$id] = @{ State = $last; Name = [string]$kept[$id].Name; Missing = $(if ([string]$kept[$id].Missing) { [string]$kept[$id].Missing } else { $today }) }
    }
    [pscustomobject]@{ Enough = ($CanRead -ge 1 -and $missing.Count -eq 0); Most = [long]$subs.Count; Subs = $subs; Gone = $gone.ToArray(); Missing = $missing.ToArray(); MissingIds = $ids.ToArray() }
}

function Get-SIMissingSubscriptionSql {
    <#
        AN AZURE SUBSCRIPTION THAT CAN'T BE READ ANY MORE, and that Azure doesn't call gone: its records are kept, they are not retired
        and their findings don't close; everything else goes on. Which ones: cfg.InstallState 'SourceRows:azure', subs[id].missing.
        A record belongs to a subscription by its own resource id (one that is too long is stored under its fingerprint; the whole id is
        then in its document, and without a document it is not known, so it is kept).
          Keep    at the close of a collection (@ctText, @engine, @f = the feeds that were read whole): what the last whole collection had
                  of them is taken along to this one. What was not in it any more was gone before the right was, and stays so. A record
                  type of which nothing else came in is taken along as "not complete": an empty answer is not believed. Answers Kept.
          Count   how many Azure resources we have of one subscription (@sub). Answers N.
          Assets  K, N, Name: N = 2 a subscription (Name = its name), N = 1 a CI with a record in one of them, N = 3 the owner key of an
                  open finding in one of them that has no CI.
    #>
    param([Parameter(Mandatory)][ValidateSet('Keep', 'Count', 'Assets')][string]$Name)
    $which = @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @m TABLE (Sub NVARCHAR(36) NOT NULL PRIMARY KEY, Name NVARCHAR(200) NULL);
DECLARE @k TABLE (RecordKey NVARCHAR(450) NOT NULL PRIMARY KEY);
'@
    $marked = @'

IF OBJECT_ID('cfg.InstallState') IS NOT NULL
    INSERT @m (Sub, Name)
    SELECT LEFT(LOWER(q.[key]), 36), MAX(LEFT(JSON_VALUE(q.[value], '$.name'), 200))
    FROM cfg.InstallState i CROSS APPLY OPENJSON(i.Value) s CROSS APPLY OPENJSON(s.[value], '$.subs') q
    WHERE i.Name = N'SourceRows:azure' AND s.[key] = N'AzureResources' AND JSON_VALUE(q.[value], '$.missing') <> N''
      AND LEN(q.[key]) = 36 AND q.[key] NOT LIKE N'%[^0-9a-fA-F-]%'
    GROUP BY LEFT(LOWER(q.[key]), 36);
'@
    $keys = @'

IF OBJECT_ID('sidata.CiRecord') IS NOT NULL AND EXISTS (SELECT 1 FROM @m)
BEGIN
    INSERT @k (RecordKey)
    SELECT DISTINCT r.RecordKey FROM @m m CROSS JOIN (VALUES (N'azure'), (N'mdc')) p (P)
    JOIN sidata.CiRecord r ON r.RecordKey LIKE p.P + N':/subscriptions/' + m.Sub + N'%';
    INSERT @k (RecordKey)
    SELECT DISTINCT r.RecordKey FROM sidata.CiRecord r
    JOIN @m m ON ISNULL(CASE WHEN ISJSON(r.DocJson) = 1 THEN JSON_VALUE(r.DocJson, '$.si_record_key') END, N':/subscriptions/' + m.Sub) LIKE N'%:/subscriptions/' + m.Sub + N'%'
    WHERE r.RecordKey LIKE N'azure:sha256:%' OR r.RecordKey LIKE N'mdc:sha256:%';
END;
'@
    switch ($Name) {
        'Keep' { $which + $marked + $keys + @'

DECLARE @n INT = 0;
IF EXISTS (SELECT 1 FROM @k)
BEGIN
    DECLARE @ct DATETIME2(3) = TRY_CONVERT(DATETIME2(3), NULLIF(@ctText, N''), 127);
    DECLARE @fd TABLE (Provider NVARCHAR(32) NOT NULL, RecordType NVARCHAR(32) NOT NULL);
    INSERT @fd SELECT DISTINCT f.Provider, ISNULL(f.RecordType, N'') FROM OPENJSON(@f) WITH (Provider NVARCHAR(32), RecordType NVARCHAR(32)) f WHERE f.Provider IS NOT NULL;
    -- per record type: when it was last read whole before this collection (no register = not known: everything is kept)
    DECLARE @last TABLE (Provider NVARCHAR(32) NOT NULL, RecordType NVARCHAR(32) NOT NULL, At DATETIME2(3) NULL);
    INSERT @last (Provider, RecordType) SELECT DISTINCT r.Provider, ISNULL(r.RecordType, N'') FROM @k k JOIN sidata.CiRecord r ON r.RecordKey = k.RecordKey;
    IF OBJECT_ID('sidata.RecordCollection') IS NOT NULL
        UPDATE l SET At = (SELECT MAX(c.CollectionTime) FROM sidata.RecordCollection c WHERE c.Provider = l.Provider AND c.RecordType = l.RecordType AND c.State = N'good'
                             AND c.CollectionTime < @ct AND (ISNULL(@engine, N'') = N'' OR ISNULL(c.Engine, N'') = @engine))
        FROM @last l;
    UPDATE r SET CollectionTime = @ct, Complete = CASE WHEN EXISTS (SELECT 1 FROM @fd f WHERE f.Provider = r.Provider AND f.RecordType = ISNULL(r.RecordType, N'')) THEN 1 ELSE 0 END
    FROM sidata.CiRecord r JOIN @k k ON k.RecordKey = r.RecordKey JOIN @last l ON l.Provider = r.Provider AND l.RecordType = ISNULL(r.RecordType, N'')
    WHERE @ct IS NOT NULL AND r.CollectionTime < @ct AND r.CollectionTime >= ISNULL(l.At, '19000101') AND r.Provider IN (SELECT Provider FROM @fd);
    SET @n = @@ROWCOUNT;
END;
SELECT @n AS Kept;
'@ }
        'Count' { $which + @'

INSERT @m (Sub) SELECT LOWER(@sub) WHERE LEN(@sub) = 36 AND @sub NOT LIKE N'%[^0-9a-fA-F-]%';
'@ + $keys + @'

SELECT COUNT(*) AS N FROM @k k WHERE EXISTS (SELECT 1 FROM sidata.CiRecord r WHERE r.RecordKey = k.RecordKey AND r.Provider = N'azure' AND r.RecordType = N'azure_resource');
'@ }
        'Assets' { $which + $marked + $keys + @'

DECLARE @o TABLE (K NVARCHAR(450) NOT NULL, N INT NOT NULL, Name NVARCHAR(200) NULL);
INSERT @o (K, N, Name) SELECT Sub, 2, Name FROM @m;
IF EXISTS (SELECT 1 FROM @k)
    INSERT @o (K, N) SELECT DISTINCT r.CiId, 1 FROM @k k JOIN sidata.CiRecord r ON r.RecordKey = k.RecordKey WHERE NULLIF(r.CiId, N'') IS NOT NULL;
IF OBJECT_ID('sidata.CiFindingState') IS NOT NULL AND EXISTS (SELECT 1 FROM @m)
    INSERT @o (K, N) SELECT DISTINCT s.OwnerKey, 3 FROM @m m JOIN sidata.CiFindingState s ON s.OwnerKey LIKE N'asset:/subscriptions/' + m.Sub + N'%' WHERE s.State <> N'closed';
SELECT K, N, Name FROM @o;
'@ }
    }
}

function Read-SIMissingSubscriptionAssets {
    <# What must stay as it is because its Azure subscription can't be read any more -> @{ Known; Subs (ids); Text (names and ids);
       Cis (CI ids); Owners (CI ids and the owner keys of open findings without a CI); Why }. None missing: everything empty.
       Known = $false: it could not be read, and the caller then retires and closes nothing. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $set = { New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
    $out = [ordered]@{ Known = $true; Subs = @(); Text = ''; Cis = (& $set); Owners = @(); Why = '' }
    try {
        $val = { param($r, $n) if ($r -is [System.Collections.IDictionary]) { $r[$n] } elseif ($r -and $r.PSObject.Properties[$n]) { $r.$n } else { $null } }
        $own = & $set; $subs = & $set; $names = New-Object System.Collections.Generic.List[string]
        foreach ($r in @(& $Invoke (Get-SIMissingSubscriptionSql 'Assets') @{} 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })) {
            $k = ([string](& $val $r 'K')).Trim(); if (-not $k) { continue }
            switch ([string](& $val $r 'N')) {
                '1' { [void]$out.Cis.Add($k); [void]$own.Add($k) }
                '2' { $n = [string](& $val $r 'Name'); if ($subs.Add($k)) { $names.Add(('{0} ({1})' -f $(if ($n) { $n } else { 'subscription' }), $k)) } }
                '3' { [void]$own.Add($k) }
            }
        }
        $out.Subs = [string[]]@($subs); $out.Owners = [string[]]@($own)
        if ($names.Count) { $out.Text = ('Azure subscription {0}{1}, which SecurityInsight can''t read any more' -f (@($names | Sort-Object | Select-Object -First 5) -join ', '), $(if ($names.Count -gt 5) { ' and {0} more' -f ($names.Count - 5) } else { '' })) }
    } catch { $out.Known = $false; $out.Why = ('which Azure subscriptions can''t be read any more could not be read ({0})' -f (("$($_.Exception.Message)" -replace '\s+', ' ').Trim())) }
    [pscustomobject]$out
}

function Read-SIEmptySourceAssets {
    <# The assets we know from a source that gives nothing (rows 0) while that is not proven (no emptyAt: Update-SISourceRowsState): they keep their
       state until its rows come back, its own count proves it or a SuperAdmin accepts it on Guards. A source that is switched off holds nothing back;
       Exposure Graph only what no other source recorded. -> @{ Known; Keys (CI ids); Damaged (kinds whose kept record is no JSON: the
       caller retires none of them); Why }. Known = $false: the caller retires nothing. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [AllowNull()][AllowEmptyCollection()][string[]]$SourcesOff)
    try {
        if ($null -eq $SourcesOff) { if (-not (Get-Command -Name Get-SICiSourcesOff -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-CiBuildSql.ps1')) }; $SourcesOff = @(Get-SICiSourcesOff) }
        $rows = @(& $Invoke @'
IF OBJECT_ID('sidata.CiRecord') IS NULL OR OBJECT_ID('sidata.Ci') IS NULL OR OBJECT_ID('cfg.InstallState') IS NULL SELECT CAST(NULL AS NVARCHAR(64)) AS CiId WHERE 1 = 0;
ELSE SELECT DISTINCT r.CiId FROM cfg.InstallState AS s CROSS APPLY OPENJSON(CASE WHEN s.Name LIKE N'SourceRows:%' AND ISJSON(s.Value) = 1 THEN s.Value ELSE N'{}' END) AS j
JOIN (VALUES (N'endpoint', N'MDE', N'mde', N'device'), (N'endpoint', N'Entra', N'entra', N'device'), (N'identity', N'EntraUsers', N'entra', N'user'), (N'identity', N'EntraServicePrincipals', N'entra', N'service_principal'), (N'azure', N'AzureResources', N'azure', N'*'),
             (N'endpoint', N'ExposureGraph', N'eg', N'device'), (N'endpoint', N'EndpointEG', N'eg', N'device'), (N'azure', N'ExposureGraph', N'eg', N'azure_resource')) AS m (Engine, Source, Provider, RecordType) ON s.Name = N'SourceRows:' + m.Engine AND j.[key] = m.Source
JOIN sidata.CiRecord AS r ON r.Provider = m.Provider AND m.RecordType IN (r.RecordType, N'*') JOIN sidata.Ci AS c ON c.CiId = r.CiId AND ISNULL(c.Lifecycle, N'') <> N'retired'
WHERE JSON_VALUE(CASE WHEN j.[type] = 5 THEN j.[value] END, '$.rows') = N'0' AND ISNULL(JSON_VALUE(CASE WHEN j.[type] = 5 THEN j.[value] END, '$.emptyAt'), N'') = N'' AND @off NOT LIKE N'%|' + m.Provider + N'|%'
  AND (m.Provider <> N'eg' OR NOT EXISTS (SELECT 1 FROM sidata.CiRecord AS o WHERE o.CiId = r.CiId AND o.Provider <> N'eg'))
UNION ALL SELECT s.Name COLLATE DATABASE_DEFAULT FROM cfg.InstallState AS s WHERE s.Name IN (N'SourceRows:endpoint', N'SourceRows:azure', N'SourceRows:identity') AND ISJSON(s.Value) = 0;
'@ @{ off = ('|{0}|' -f (@($SourcesOff) -join '|')) } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        $ids = @($rows | ForEach-Object { if ($_ -is [System.Collections.IDictionary]) { [string]$_['CiId'] } else { [string]$_.CiId } } | Where-Object { $_ })
        [pscustomobject]@{ Known = $true; Keys = [string[]]@($ids -notlike 'SourceRows:*'); Damaged = [string[]]@($ids -like 'SourceRows:*' -replace '^SourceRows:'); Why = '' }
    } catch { [pscustomobject]@{ Known = $false; Keys = [string[]]@(); Damaged = [string[]]@(); Why = ('which sources give nothing could not be read ({0})' -f (("$($_.Exception.Message)" -replace '\s+', ' ').Trim())) } }
}

function Test-SIMissingSubscriptionKey {
    <# PURE. Is this asset (its CI id, or its own resource id) in a subscription that can't be read any more? -Missing: Read-SIMissingSubscriptionAssets. #>
    param([AllowEmptyString()][AllowNull()][string]$Key, $Missing)
    if ($null -eq $Missing -or -not @($Missing.Subs).Count) { return $false }
    $k = ([string]$Key).Trim()
    if (-not $k) { return $false }
    if ($Missing.Cis.Contains($k)) { return $true }
    if ($k -notmatch '(?i)^(?:asset:)?/subscriptions/([0-9a-f-]{36})(?:/|$)') { return $false }
    @($Missing.Subs) -contains $Matches[1]
}

function Resolve-SISubscriptionReleases {
    <#
        A PERSON CAN SAY THAT A MISSING SUBSCRIPTION IS REALLY NOT OURS ANY MORE, by the road of "far fewer assets from one source": each one
        is offered under Operations > Guards (safety checks), "Held now"; a release counts for that subscription, once. It is then taken
        out of -Scope (Subs, Missing, MissingIds), so its resources are judged like every other. One that can be read again, or that
        Azure calls gone, has no open question any more (-Before: what was kept). Returns the texts of what was accepted. Never throws:
        what can't be read stays kept.
    #>
    param([Parameter(Mandatory)]$Scope, [AllowNull()]$Before)
    $told = New-Object System.Collections.Generic.List[string]
    $was = @(); if ($Before -and $Before.Subs) { $was = @($Before.Subs.Keys | Where-Object { [string]$Before.Subs[$_].Missing }) }
    if (-not @($Scope.MissingIds).Count -and -not $was.Count) { return $told.ToArray() }
    try {
        if (-not (Get-Command -Name Save-SIRecordDropHolds -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-RecordSql.ps1')) }
        if (-not (Get-Command -Name Get-SIItemValue -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-Conditions.ps1')) }
        if (-not (Get-Command -Name Get-SIVulnReleaseSql -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'close-loop', '_shared', 'SI-VulnRelease.ps1')) }
        $inv = New-SIRecordSqlInvoke
        if (-not $inv) { return $told.ToArray() }
        $now = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)
        $new = { param($Id, $Name) [pscustomobject]@{ Provider = 'azure'; RecordType = ('resources of subscription {0}{1}' -f $(if ($Name) { ([string]$Name).Substring(0, [Math]::Min(30, ([string]$Name).Length)) + ' ' } else { '' }), $Id); Feed = ('subscription|{0}' -f $Id)
                                                       Action = 'hold'; Baseline = 1; Now = 0; Percent = 0; ChangePercent = -100; Confirmed = $false; Event = $false; Text = '' } }
        foreach ($id in @($Scope.MissingIds)) {
            $drop = & $new $id $Scope.Subs[$id].Name
            $row = @(& $inv (Get-SIMissingSubscriptionSql 'Count') @{ sub = [string]$id } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
            $n = 0; if ($row) { $n = [int](Get-SIItemValue $row 'N') }
            $drop.Baseline = [Math]::Max(1, $n)
            $used = @(Resolve-SIRecordDropReleases -Drops @($drop) -Invoke $inv -Engine 'azure')
            Save-SIRecordDropHolds -Drops @($drop) -Used $used -Invoke $inv -Engine 'azure' -CollectionTimeText $now
            if ($drop.Action -ne 'accept') { continue }
            $told.Add([string]$drop.Text)
            $i = [array]::IndexOf([string[]]@($Scope.MissingIds), [string]$id)
            $Scope.Missing = [string[]]@(for ($x = 0; $x -lt @($Scope.Missing).Count; $x++) { if ($x -ne $i) { @($Scope.Missing)[$x] } })
            $Scope.MissingIds = [string[]]@(@($Scope.MissingIds) | Where-Object { $_ -ne $id })
            $Scope.Subs.Remove($id); $Scope.Most = [long]$Scope.Subs.Count
        }
        foreach ($id in @($was | Where-Object { @($Scope.MissingIds) -notcontains $_ })) {
            $null = & $inv (Get-SIVulnReleaseSql 'Supersede') @{ Connector = (Get-SIRecordDropConnector -Drop (& $new $id $Before.Subs[$id].Name) -Engine 'azure'); GuardId = $script:SIRecordDropGuardId; RunId = $now; ByKey = '0'; Text = 'this subscription is not missing any more' } 'rows'
        }
    } catch { Write-Warning ('Azure subscriptions: whether somebody accepted that one is gone could not be read or offered -- {0}. What we have of it stays as it is.' -f $_.Exception.Message) }
    $told.ToArray()
}

function Get-SISourceRowsName { param([Parameter(Mandatory)][string]$Engine) (Get-SISourceStreakName -Engine $Engine) -replace '^SourceStreak:', 'SourceRows:' }

function Get-SISourceEmptyVerdict {
    <#
        PURE. What zero rows of one source mean. -Before: hashtable source -> @{ Rows; At; ZeroSince }; $null = it could not be
        read. Returns 'off' (switched off in the collection scope: complete and empty) | 'never' (it had none before either) |
        'sudden' (it had rows) | 'accepted' (it had rows, and by its own count it was empty at the last collection and is now:
        -CountedEmpty) | 'first' (no earlier collection on record) | 'unknown' (what it gave before could not be read).
    #>
    param([Parameter(Mandatory)][string]$Source, [hashtable]$Before, [string[]]$SourcesOff = @(), [bool]$CountedEmpty = $false)
    $p = [string]$script:SIDiscoverySourceProvider[$Source]
    if ($p -and @($SourcesOff) -contains $p) { return 'off' }
    if ($null -eq $Before) { return 'unknown' }
    if (-not $Before.ContainsKey($Source)) { return 'first' }
    if ([long]$Before[$Source].Rows -gt 0) { if ($CountedEmpty -and [string]$Before[$Source].ZeroCounted) { return 'accepted' }; return 'sudden' }
    'never'
}

# what each source brings, as a person reads it on the Guards page (behind the name of the provider)
$script:SIDiscoverySourceBrings = @{ MDE = 'devices (the whole list)'; Entra = 'devices (the whole list)'; EntraUsers = 'users (the whole list)'; EntraServicePrincipals = 'apps (the whole list)'; ARG = 'servers'
                                     AzureResources = 'resources (the whole list)'; ExposureGraph = 'devices (the whole list)'; EndpointEG = 'device activity'; AdComputersEG = 'AD computers'; ExposureGraphPeople = 'people (their critical AD groups)'; Shodan = 'addresses' }

# the sources that cannot prove by a count of their own that they are empty, and the records each of them writes (as the CI build
# maps them, Get-SICiRetireSql). Entra's devices and the Azure resources count themselves: those need nobody
$script:SIDiscoverySourceAsks = @{ MDE = @('mde', 'device'); EntraUsers = @('entra', 'user'); EntraServicePrincipals = @('entra', 'service_principal'); EndpointEG = @('eg', 'device'); ExposureGraphPeople = @('eg', 'user'); Shodan = @('shodan', 'public_ip')
                                   ExposureGraph = @('eg', 'device'); 'azure|ExposureGraph' = @('eg', 'azure_resource') }

function Get-SISourceKnownAssets {
    <#
        How many assets that are not retired have a record of this source: what waits when the source has nothing left and nobody has
        said that this is right. 0 = none, a source that counts for itself, no database, or not readable (nobody is then asked).
        Exposure Graph mirrors the others: an asset another source recorded does not wait for it. A person's critical AD groups come from there
        only, so every person with a record of it counts. Reads only. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Source, [string]$Engine = '')
    $feed = $script:SIDiscoverySourceAsks[('{0}|{1}' -f $Engine, $Source)]; if (-not $feed) { $feed = $script:SIDiscoverySourceAsks[$Source] }
    if (-not $feed) { return 0L }
    try {
        if (-not (Get-Command -Name New-SIRecordSqlInvoke -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-RecordSql.ps1')) }
        $inv = New-SIRecordSqlInvoke
        if (-not $inv) { return 0L }
        $n = & $inv @'
IF OBJECT_ID('sidata.CiRecord') IS NULL OR OBJECT_ID('sidata.Ci') IS NULL SELECT CAST(0 AS bigint);
ELSE SELECT COUNT_BIG(DISTINCT r.CiId) FROM sidata.CiRecord AS r JOIN sidata.Ci AS c ON c.CiId = r.CiId
WHERE r.Provider = @Provider AND r.RecordType = @RecordType AND ISNULL(c.Lifecycle, N'') <> N'retired'
  AND (@Provider <> N'eg' OR @RecordType = N'user' OR NOT EXISTS (SELECT 1 FROM sidata.CiRecord AS o WHERE o.CiId = r.CiId AND o.Provider <> N'eg'));
'@ @{ Provider = $feed[0]; RecordType = $feed[1] } 'scalar'
        if ($null -eq $n -or $n -is [System.DBNull]) { return 0L }
        return [long]$n
    } catch { Write-Warning ("discovery source '{0}': how many assets we still know from it could not be read -- {1}. Nobody is asked now; the next collection tries again." -f $Source, $_.Exception.Message) }
    0L
}

function Resolve-SISourceEmptyRelease {
    <#
        A SOURCE THAT SUDDENLY GIVES NOTHING IS HELD FOR A PERSON, by the road of "far fewer assets from one source"
        (SI-RecordSql.ps1): offered under Operations > Guards (safety checks), "Held now", once per source; a release by a
        SuperAdmin is used once. Returns the drop: Action 'accept' (somebody accepted that it is empty) or 'hold'. No database
        (Community) or not readable = 'hold'. Never throws.
    #>
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Engine, [Parameter(Mandatory)][long]$Rows)
    $brings = [string]$script:SIDiscoverySourceBrings[$Source]; if (-not $brings) { $brings = $Source }
    $drop = [pscustomobject]@{ Provider = (Get-SIDiscoverySourceProvider -Source $Source); RecordType = $brings; Feed = ('source|{0}' -f $Source); Action = 'hold'; Baseline = [int][Math]::Min($Rows, [long][int]::MaxValue); Now = 0
                               Percent = 0; ChangePercent = -100; Confirmed = $false; Event = $false; Text = '' }
    try {
        if (-not (Get-Command -Name Save-SIRecordDropHolds -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-RecordSql.ps1')) }
        if (-not (Get-Command -Name Get-SIItemValue -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'data-model', 'SI-Conditions.ps1')) }
        $inv = New-SIRecordSqlInvoke
        if (-not $inv) { return $drop }
        $used = @(Resolve-SIRecordDropReleases -Drops @($drop) -Invoke $inv -Engine $Engine)
        Save-SIRecordDropHolds -Drops @($drop) -Used $used -Invoke $inv -Engine $Engine -CollectionTimeText ([datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture))
    } catch { Write-Warning ("discovery source '{0}': whether somebody accepted that it is empty could not be read -- {1}. It stays held." -f $Source, $_.Exception.Message) }
    $drop
}

function Update-SISourceRowsState {
    <# PURE. The kept rows after this collection: -Now source -> rows. Rows: they replace what was kept. None: 'sudden' keeps the
       earlier number and remembers since when (-Counted: the source itself counted none -- remembered too, and forgotten when
       the next time it does not), everything else is kept as none. A source not in -Now stays as it was, but two in a row are
       then no longer two in a row. -Scopes source -> places it could be read in: the most of them is kept. -Subs source -> which
       subscriptions those are (Resolve-SISourceScopes).
       EmptyAt = the newest time it was PROVEN that the source is empty: by its own count twice in a row (-Counted), or because a
       SuperAdmin accepted it (-Released). An accepted source that is still empty moves it on. It goes when the source gives rows, and on
       a night its zero proves nothing (-NotProven: switched off, or not everything could be read; or its own count was the proof and is
       not there now). The CI build reads it: only then the last assets of an empty source may retire (Get-SICiRetireSql). #>
    param([hashtable]$Before = @{}, [hashtable]$Now = @{}, [string[]]$Sudden = @(), [string[]]$Counted = @(), [hashtable]$Scopes = @{}, [hashtable]$Subs = @{}, [string[]]$Released = @(), [string[]]$NotProven = @(), $NowUtc)
    $t = if ($NowUtc) { ([datetime]$NowUtc).ToUniversalTime() } else { [datetime]::UtcNow }
    $text = $t.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
    $s = @{}
    if ($Before) { foreach ($k in @($Before.Keys)) { $s[[string]$k] = @{ Rows = [long]$Before[$k].Rows; At = [string]$Before[$k].At; ZeroSince = [string]$Before[$k].ZeroSince; ZeroCounted = $(if (@($Counted) -contains [string]$k) { [string]$Before[$k].ZeroCounted } else { '' }); EmptyAt = [string]$Before[$k].EmptyAt; Scopes = [long]$Before[$k].Scopes; Subs = $Before[$k].Subs } } }
    foreach ($k in @($Now.Keys)) {
        $most = 0L; $which = $null; if ($s.ContainsKey([string]$k)) { $most = [long]$s[[string]$k].Scopes; $which = $s[[string]$k].Subs }
        if ([long]$Now[$k] -gt 0) { $s[[string]$k] = @{ Rows = [long]$Now[$k]; At = $text; ZeroSince = ''; ZeroCounted = ''; EmptyAt = ''; Scopes = $most; Subs = $which }; continue }
        if (@($Sudden) -contains [string]$k -and $s.ContainsKey([string]$k)) {
            if (-not $s[[string]$k].ZeroSince) { $s[[string]$k].ZeroSince = $text }
            if (@($Counted) -contains [string]$k -and -not $s[[string]$k].ZeroCounted) { $s[[string]$k].ZeroCounted = $text }
            continue
        }
        $was = @{ ZeroCounted = ''; EmptyAt = '' }; if ($Before -and $Before.ContainsKey([string]$k)) { $was = $Before[[string]$k] }
        $byCount = @($Counted) -contains [string]$k
        $proven = if (@($Released) -contains [string]$k) { $true } elseif (@($NotProven) -contains [string]$k) { $false } elseif ($byCount -and [string]$was.ZeroCounted) { $true } else { [bool]([string]$was.EmptyAt) -and ($byCount -or -not [string]$was.ZeroCounted) }
        $s[[string]$k] = @{ Rows = 0L; At = $text; ZeroSince = ''; ZeroCounted = $(if (-not $byCount) { '' } elseif ([string]$was.ZeroCounted) { [string]$was.ZeroCounted } else { $text }); EmptyAt = $(if ($proven) { $text } else { '' }); Scopes = $most; Subs = $which }
    }
    # (its own count was the proof and it was not read this night: two in a row starts again, and so does the proof)
    if ($Before) { foreach ($k in @($Before.Keys)) { if (-not $Now.ContainsKey([string]$k) -and [string]$Before[$k].ZeroCounted -and @($Counted) -notcontains [string]$k) { $s[[string]$k].EmptyAt = '' } } }
    foreach ($k in @($Scopes.Keys)) { if ($s.ContainsKey([string]$k) -and [long]$Scopes[$k] -gt [long]$s[[string]$k].Scopes) { $s[[string]$k].Scopes = [long]$Scopes[$k] } }
    foreach ($k in @($Subs.Keys)) { if ($s.ContainsKey([string]$k) -and $null -ne $Subs[$k]) { $s[[string]$k].Subs = $Subs[$k] } }
    $s
}

function Read-SISourceRows {
    <# What each source of this engine gave before -> @{ Store (a place to keep it exists); Before (hashtable; $null = could not be read); Why }. Never throws. #>
    param([Parameter(Mandatory)][string]$Engine, $Store)
    if (-not $Store) { $Store = $global:SI_ProSettingsStore }
    if (-not $Store) { return [pscustomobject]@{ Store = $false; Before = @{}; Why = '' } }
    try {
        $rows = @(& $Store.Invoke (Get-SISourceStreakReadSql) @{ Name = (Get-SISourceRowsName -Engine $Engine) } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        $raw = ''
        if ($rows.Count) { $r0 = $rows[0]; $raw = if ($r0 -is [System.Collections.IDictionary]) { [string]$r0['Value'] } elseif ($r0.PSObject.Properties['Value']) { [string]$r0.Value } else { [string]$r0 } }
        $h = @{}
        if ($raw.Trim()) {
            $toText = { param($v) if ($v -is [datetime]) { $v.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$v } }
            foreach ($p in @(($raw | ConvertFrom-Json -ErrorAction Stop).PSObject.Properties)) {
                if ($null -eq $p.Value) { continue }
                $h[[string]$p.Name] = @{ Rows = [long]$p.Value.rows; At = (& $toText $p.Value.at); ZeroSince = (& $toText $p.Value.zeroSince); ZeroCounted = (& $toText $p.Value.zeroCounted); EmptyAt = (& $toText $p.Value.emptyAt); Scopes = [long]$p.Value.scopes; Subs = $null }
                if ($p.Value.subs) { $m = @{}; foreach ($q in @($p.Value.subs.PSObject.Properties)) { $m[[string]$q.Name] = @{ State = [string]$q.Value.state; Name = [string]$q.Value.name; Missing = (& $toText $q.Value.missing) } }; $h[[string]$p.Name].Subs = $m }
            }
        }
        [pscustomobject]@{ Store = $true; Before = $h; Why = '' }
    } catch { [pscustomobject]@{ Store = $true; Before = $null; Why = (("$($_.Exception.Message)" -replace '\s+', ' ').Trim()) } }
}

function Save-SISourceRows {
    <# Keeps what each source gave (one row per engine). Throws when it cannot be written. #>
    param([Parameter(Mandatory)][string]$Engine, [Parameter(Mandatory)][hashtable]$State, $Store)
    if (-not $Store) { $Store = $global:SI_ProSettingsStore }
    if (-not $Store) { return }
    $o = [ordered]@{}
    foreach ($k in @($State.Keys | Sort-Object)) { $o[[string]$k] = [ordered]@{ rows = [long]$State[$k].Rows; at = [string]$State[$k].At; zeroSince = [string]$State[$k].ZeroSince; zeroCounted = [string]$State[$k].ZeroCounted; emptyAt = [string]$State[$k].EmptyAt; scopes = [long]$State[$k].Scopes }
        if ($State[$k].Subs -and $State[$k].Subs.Count) { $m = [ordered]@{}; foreach ($id in @($State[$k].Subs.Keys | Sort-Object)) { $m[[string]$id] = [ordered]@{ state = [string]$State[$k].Subs[$id].State; name = [string]$State[$k].Subs[$id].Name }; if ([string]$State[$k].Subs[$id].Missing) { $m[[string]$id]['missing'] = [string]$State[$k].Subs[$id].Missing } }; $o[[string]$k]['subs'] = $m } }
    $null = & $Store.Invoke (Get-SISourceStreakSaveSql) ([ordered]@{ Name = (Get-SISourceRowsName -Engine $Engine); Value = (ConvertTo-Json -InputObject $o -Compress -Depth 4); By = 'si-engine (discovery sources)' }) 'nonquery'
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

#  READ WHOLE / NOT IN THIS TENANT / NOT READ, per source, of the newest collection: the pages say it (web app, SourceReads.cs). One row per
#  engine, 'SourceReads:<engine>': {"at":"<utc>","notInTenant":{"<source>":"<product>"},"notRead":["<source>"]}, written anew every time.
function ConvertTo-SISourceReadsValue {
    <# PURE. -NotInTenant: source -> the product the tenant has no licence for; -NotRead: the sources that were not read, or not whole. #>
    param([System.Collections.IDictionary]$NotInTenant = @{}, [string[]]$NotRead = @(), $NowUtc)
    $now = if ($NowUtc) { ([datetime]$NowUtc).ToUniversalTime() } else { [datetime]::UtcNow }
    $a = [ordered]@{}; foreach ($k in @($NotInTenant.Keys | Sort-Object)) { $a[[string]$k] = [string]$NotInTenant[$k] }
    ConvertTo-Json -InputObject ([ordered]@{ at = $now.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture); notInTenant = $a; notRead = @($NotRead | Where-Object { "$_".Trim() } | Sort-Object -Unique) }) -Compress -Depth 4
}

function Save-SISourceReads {
    <# Keeps it, one row per engine; without a store nothing is kept. Throws when it cannot be written. #>
    param([Parameter(Mandatory)][string]$Engine, [System.Collections.IDictionary]$NotInTenant = @{}, [string[]]$NotRead = @(), $Store)
    if (-not $Store) { $Store = $global:SI_ProSettingsStore }
    if (-not $Store) { return }
    $name = (Get-SISourceStreakName -Engine $Engine) -replace '^SourceStreak:', 'SourceReads:'
    $null = & $Store.Invoke (Get-SISourceStreakSaveSql) ([ordered]@{ Name = $name; Value = (ConvertTo-SISourceReadsValue -NotInTenant $NotInTenant -NotRead $NotRead); By = 'si-engine (discovery sources)' }) 'nonquery'
}

function Get-SISourceStreakReadSql { "IF OBJECT_ID('cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = @Name;" }

#  THE PERMISSIONS OF MANY APPS COULD NOT BE READ. Up to 10 apps are shown as "not known", each with its findings. More than 10 is
#  a read that failed, not a fact about each app: that night the reports that need the permissions keep their last complete result
#  (RA-SqlStream.ps1 Resolve-RAPermissionUpstream). Not for ever: from the 4th collection in a row the apps are shown as not known, so a
#  new finding is never hidden for long. Kept in cfg.InstallState; the data quality page reads it (SI-DataQuality.ps1).
$script:SIAppPermissionName = 'AppPermissionsNotRead'
$script:SIAppPermissionLimit = 10
$script:SIAppPermissionHoldRuns = 3

function ConvertFrom-SIAppPermissionState {
    <# PURE. The stored text -> @{ Apps; Held; Runs; Why }; nothing stored or not readable = all 0. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $o = $null; if ($Value) { try { $o = $Value | ConvertFrom-Json -ErrorAction Stop } catch { $o = $null } }
    $n = { param($p) $i = 0; if ($o -and $o.PSObject.Properties[$p]) { [void][int]::TryParse("$($o.$p)", [ref]$i) }; $i }
    [pscustomobject]@{ Apps = (& $n 'apps'); Runs = (& $n 'runs'); Held = [bool]($o -and $o.PSObject.Properties['held'] -and $o.held -eq $true); Why = [string]$(if ($o -and $o.PSObject.Properties['why']) { $o.why }) }
}

function Invoke-SIAppPermissionStreak {
    <#
        After the apps were read: of how many the permissions are not known (-Apps), and the first reason. Counts the collections in a
        row with more than 10, and answers @{ Hold; Runs; Code; Text } -- Code / Text: what the run says ('' = nothing). Without a
        database nothing can be counted, so nothing is held. A count that can't be read or kept counts as the first. Never throws.
    #>
    param([Parameter(Mandatory)][int]$Apps, [AllowEmptyString()][string]$Why, $Store = $global:SI_ProSettingsStore)
    $many = $Apps -gt $script:SIAppPermissionLimit
    $why1 = ((($Why -replace 'https?://\S+', '') -replace '[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}', '') -replace '\s+', ' ').Trim()
    if ($why1.Length -gt 200) { $why1 = $why1.Substring(0, 200) }
    $runs = $(if ($many) { 1 } else { 0 }); $hold = $many -and $null -ne $Store
    if ($Store) {
        try {
            $row = @(& $Store.Invoke (Get-SISourceStreakReadSql) @{ Name = $script:SIAppPermissionName } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
            $value = if ($null -eq $row) { '' } elseif ($row -is [System.Collections.IDictionary]) { [string]$row['Value'] } else { [string]$row.Value }
            $was = ConvertFrom-SIAppPermissionState -Value $value
            if ($many) { $runs = $was.Runs + 1; $hold = $runs -le $script:SIAppPermissionHoldRuns }
            if ($many -or $was.Apps -gt 0) {
                $now = [ordered]@{ apps = $(if ($many) { $Apps } else { 0 }); runs = $runs; held = $hold; why = $(if ($many) { $why1 } else { '' }) }
                $null = & $Store.Invoke (Get-SISourceStreakSaveSql) ([ordered]@{ Name = $script:SIAppPermissionName; Value = (ConvertTo-Json -InputObject $now -Compress); By = 'si-engine (discovery sources)' }) 'nonquery'
            }
        } catch { Write-Host (' [INFO] of how many apps the permissions were not read could not be counted -- {0}' -f (("$($_.Exception.Message)" -replace '\s+', ' ').Trim())) }
    }
    $code = ''; $text = ''
    if ($many) {
        $code = $(if ($hold) { 'app-permissions-held' } else { 'app-permissions-shown' })
        $text = 'the permissions of {0} apps could not be read' -f $Apps
        if ($why1) { $text += ' ({0})' -f $why1 }
        $text += $(if ($hold) { ', {0} collection(s) in a row -- the reports that need them keep their last complete result and close nothing (one that has none yet shows what was read); from the {1}th in a row these apps are shown as not known' -f $runs, ($script:SIAppPermissionHoldRuns + 1) }
                   else { ', {0} collection(s) in a row -- these apps are shown as not known in the reports that need them' -f $runs })
    }
    [pscustomobject]@{ Hold = $hold; Runs = $runs; Code = $code; Text = $text }
}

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
