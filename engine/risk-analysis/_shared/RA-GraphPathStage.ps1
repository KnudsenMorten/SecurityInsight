#Requires -Version 5.1
<#
    THE ATTACK-PATH REPORTS FROM VULNERABLE DEVICES TO AZURE, READ ONCE PER RUN AND JOINED IN SQL (REQUIREMENTS #1275
    stage 2, owner 2026-11-18: "the heavy part is read in smaller steps (once per run) and joined in SI").

    Attack_Paths_Detailed_Device_with_high_severity_vulnerabilities_allows_lateral_movement_Azure and its Summary sibling
    walk the Exposure Graph: device -[contains | has credentials of | frequently logged in by]-> secret / identity
    -[any of the six labels, 0..3]-> principal -[has role on]-> scope -[any, 0..2]-> Azure resource. Their query builds
    the whole graph (make-graph over every edge of the six labels, every identity, secret and Azure node) in EVERY query
    slice and only the devices are cut: a slice at 1/256 still timed out at the largest tenants (a fixed cost, not size).

    Here the graph is read ONCE PER RUN as two plain reads, each cut on a hash so a part of it is a part of the work:
      S1  the nodes the query's node table holds (the vulnerable devices with their device key, highest CVSS and Exposure
          Graph risk factors; every identity, secret and Azure node), each with its category and label tests evaluated by
          the query engine itself (bits), keyed by the first 32 hex digits of hash_sha256(NodeId);
      S2  the edges of the six labels (source key, target key, label class, the label text of a device edge).
    Both go through the report loop's own hunting call (Invoke-GraphHuntingQuery: its 429 / busy back-off, its 504 count,
    its row-limit check) and are written to SQL (sidata.RaGraphNode / RaGraphEdge, keyed by the run). Each part is checked:
    the rows stored = the source's count of that step, asked before and again after the read (a graph that changed while
    it was read is read again; never mixed).
    Then, in SQL, once per run: credential / identity -> principal in 0..3 steps (sidata.RaGraphCP) and role scope -> Azure
    target in 0..2 steps (sidata.RaGraphST), the target tests of the query applied. Each report slice (the engine's own
    slicing, unchanged) then asks SQL for its devices only: device -> credential -> principal -> role -> scope -> target,
    grouped by device and target, with the query's sets of each device and target BUILT IN SQL (#1275 rest: entry vectors,
    device edges, credentials, first-hop labels, reached identities -- each value exactly once; only the ordinal order of a
    set is made here, by .NET as before) -- and the rest of the report query (the CI joins, the columns, the weights, the
    scope filter) is done here in one pass, row for row as the KQL does it (ConvertTo-RAGpsDetailedRows / -SummaryRows),
    the CI lookups indexed once per process.

    SEMANTICS (probed in advanced hunting 2026-11-18, .ops\ra-stage2-probe\semantics.json):
      * an edge whose end is not in the node table is KEPT: that end is a node without properties (name "", no category);
      * a variable-length step may revisit a node (walk), and *0 includes the start node;
      * make_set keeps "" as a value; strings sort ordinally; coalesce("", x) = x; coalesce([], x) = [].
    So the graph holds EVERY edge of the six labels, and the only thing a query slice changes is that a vulnerable device
    read in another slice is a node without properties there. It can never be a device, a credential / identity or a
    target (each needs its category), and a device is never a subscription / resource group scope -- so no path is lost
    by slicing; only the principal's NAME of such a path read as "" before. The new path names it. Each run says how many
    rows that concerns (Get-RAGpsSliceRows .OtherPartPrincipal), once.

    NEVER a partial graph: a part of S1 / S2 that cannot be read, or a count that does not match, ends the load as failed
    ("lookup unavailable"): every report that needs it is NOT COMPLETE and keeps its last complete result (nothing closes).
    A query that is not exactly the one this port was written for (a custom query, a changed locked query) is not
    touched: it runs as before (Get-RAGraphStagePlan, the shape check).

    Scratch tables: keyed by the run; removed at the end of the run; every load first removes what an earlier run of the
    same kind left (a run that stopped half way) and anything older than two days.
    PowerShell 5.1-safe: no ternary, no null-conditional.
#>

$script:RAGpsReports = @{
    'Attack_Paths_Detailed_Device_with_high_severity_vulnerabilities_allows_lateral_movement_Azure' = 'Detailed'
    'Attack_Paths_Summary_Device_with_high_severity_vulnerabilities_allows_lateral_movement_Azure'  = 'Summary'
}
$script:RAGpsLabels = '"contains", "has credentials of", "frequently logged in by", "can authenticate as", "member of", "has role on"'
$script:RAGpsDeviceLabels = '"contains", "has credentials of", "frequently logged in by"'
# node bits (computed by the query engine at read time, so every category / label test is the query's own)
$script:RAGpsBit = @{ Secret = 1; Identity = 2; Azure = 4; Device = 8; Vulnerable = 16; Storage = 32; Scope = 64; Target = 128 }
$script:RAGpsSet = $null          # the run's graph in SQL: @{ RunKey; Nodes; Edges; Cp; St; Seconds }
$script:RAGpsSetFailed = $null    # the load failed (a worker of the run learns it from the manifest): the reason
$script:RAGpsWorker = $false      # this process is a queue worker: it uses the producer's load, never loads itself
$script:RAGpsShapeSaid = @{}      # report -> said once that its query is not the one this port was written for
$script:RAGpsRun = $null          # per run: rows whose principal is a device read in another slice (said once at the end)
$script:RAGpsCiCache = @{}        # the CI lookups indexed once per process (Get-RAGpsCiIndexOnce), while the lookup cache holds the same rows

# ------------------------------------------------------------------------------------------------------------------
#  S1 / S2 -- THE READS (KQL)
# ------------------------------------------------------------------------------------------------------------------
function Get-RAGpsPartFilter {
    <# PURE. Part -Page of -Pages of a read, cut on the hash of -Column (the same hash-modulo the slices use: lossless, every
       row in exactly one part, a part halved = the two parts of twice the count). '' for one part. #>
    param([Parameter(Mandatory)][string]$Column, [long]$Pages = 1, [long]$Page = 0)
    if ($Pages -le 1) { return '' }
    return ('| where (tolong(strcat("0x", substring(hash_sha256({0}), 0, 8))) % {1}) == {2}' -f $Column, $Pages, $Page)
}

function Get-RAGpsNodeKql {
    <#
        PURE. S1: the report query's node table (VulnerableDevices + Identities + Credentials + AzureNodes, the vulnerable
        device's columns exactly as VulnerableDevices / _DeviceEnrichment compute them), part -Page of -Pages, cut on the
        node id. -Count: the number of rows. Bits: 1 secret, 2 identity, 4 environmentAzure, 8 device, 16 a vulnerable-
        device row, 32 the storage-account label, 64 a subscription / resource-group label, 128 a resource label the
        query takes as a target (microsoft.*, not resources/ or authorization/, not a firewall rule). Bh = the slice hash of the device key
        (the engine's bucket filter on DeviceKey).
    #>
    param([long]$Pages = 1, [long]$Page = 0, [switch]$Count)
    $kql = @"
let _siVd = ExposureGraphNodes
| where set_has_element(Categories, "device")
| where tobool(coalesce(NodeProperties.rawData.highRiskVulnerabilityInsights.hasHighOrCritical,
                        NodeProperties.raw.highRiskVulnerabilityInsights.hasHighOrCritical,
                        NodeProperties.highRiskVulnerabilityInsights.hasHighOrCritical)) == true
| extend _ids = tostring(EntityIds)
| extend MdeDeviceId = tolower(coalesce(extract('"type":"SenseDeviceId","id":"([^"]+)"', 1, _ids), extract('"id":"([^"]+)","type":"SenseDeviceId"', 1, _ids)))
| extend DeviceKey = iif(isnotempty(MdeDeviceId), MdeDeviceId, tolower(NodeId))
| extend RawData = todynamic(NodeProperties).rawData
| extend RiskFactorsArray = todynamic(coalesce(RawData.risk.riskFactors, todynamic(NodeProperties).risk.riskFactors, dynamic([])))
| extend RiskFactorsArray = iff(isnull(RiskFactorsArray), dynamic([]), RiskFactorsArray)
| mv-apply rf = RiskFactorsArray on (
    where isnotempty(trim(" ", tostring(rf)))
    | summarize RiskFactorSet = make_set(tostring(rf))
  )
| extend RiskFactorSet = coalesce(RiskFactorSet, dynamic([]))
| project NodeId, NodeName, NodeLabel, Categories, DeviceKey, RiskFactorSet, Cvss = todouble(NodeProperties.rawData.highRiskVulnerabilityInsights.maxCvssScore), V = 1;
let _siOther = ExposureGraphNodes
| where set_has_element(Categories, "identity") or set_has_element(Categories, "secret") or set_has_element(Categories, "environmentAzure")
| project NodeId, NodeName, NodeLabel, Categories, V = 0;
union _siVd, _siOther
$(Get-RAGpsPartFilter -Column 'NodeId' -Pages $Pages -Page $Page)
"@
    if ($Count) { return ($kql.TrimEnd() + "`n| count") }
    return ($kql.TrimEnd() + "`n" + @'
| project K = substring(hash_sha256(NodeId), 0, 32), NodeId, NodeName, NodeLabel,
          Fl = toint(iff(set_has_element(Categories, "secret"), 1, 0) + iff(set_has_element(Categories, "identity"), 2, 0)
                   + iff(set_has_element(Categories, "environmentAzure"), 4, 0) + iff(set_has_element(Categories, "device"), 8, 0)
                   + iff(V == 1, 16, 0)
                   + iff(NodeLabel =~ "microsoft.storage/storageaccounts", 32, 0)
                   + iff(NodeLabel in~ ("subscriptions", "resourcegroups", "microsoft.resources/subscriptions", "microsoft.resources/resourcegroups"), 64, 0)
                   + iff(NodeLabel startswith "microsoft." and not(NodeLabel startswith "microsoft.resources/") and not(NodeLabel startswith "microsoft.authorization/") and not(NodeLabel endswith "/firewallrules"), 128, 0)),
          DeviceKey, RiskFactorSet, Cvss,
          Bh = iff(V == 1 and isnotempty(DeviceKey), tolong(strcat("0x", substring(hash_sha256(DeviceKey), 0, 8))), long(null))
'@.TrimEnd())
}

function Get-RAGpsEdgeKql {
    <# PURE. S2: every edge of the six labels make-graph is built from (an edge to a node outside the node table is kept, as
       the query keeps it), part -Page of -Pages, cut on the source id. L: 1 has role on, 2 a device edge label (contains /
       has credentials of / frequently logged in by -- Lt its text as written), 3 the others. -Count: the number of rows. #>
    param([long]$Pages = 1, [long]$Page = 0, [switch]$Count)
    $kql = @"
ExposureGraphEdges
| where EdgeLabel in~ ($($script:RAGpsLabels))
$(Get-RAGpsPartFilter -Column 'SourceNodeId' -Pages $Pages -Page $Page)
"@
    if ($Count) { return ($kql.TrimEnd() + "`n| count") }
    return ($kql.TrimEnd() + "`n" + @"
| project S = substring(hash_sha256(SourceNodeId), 0, 32), T = substring(hash_sha256(TargetNodeId), 0, 32),
          L = toint(case(EdgeLabel =~ "has role on", 1, EdgeLabel in~ ($($script:RAGpsDeviceLabels)), 2, 3)),
          Lt = iff(EdgeLabel in~ ($($script:RAGpsDeviceLabels)), EdgeLabel, "")
"@.TrimEnd())
}

# ------------------------------------------------------------------------------------------------------------------
#  SMALL PURE HELPERS
# ------------------------------------------------------------------------------------------------------------------
function Get-RAGpsValue {
    <# PURE. A column of a row however it is held: a dictionary (a hunting answer's bag, a SQL row), a compact / custom object.
       DBNull reads as $null. #>
    param($Row, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Row) { return $null }
    $v = $null
    if ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($Name)) { $v = $Row[$Name] } }
    else { $p = $Row.PSObject.Properties[$Name]; if ($p) { $v = $p.Value } }
    if ($v -is [System.DBNull]) { return $null }
    # advanced hunting writes a typed null as {} (an empty bag)
    if ($v -is [System.Collections.IDictionary] -and $v.Count -eq 0) { return $null }
    if ($v -is [System.Management.Automation.PSCustomObject] -and @($v.PSObject.Properties).Count -eq 0) { return $null }
    return $v
}

function Get-RAGpsRows {
    <# PURE. The rows of a read however the seam handed them: the rows, or one array holding them (a reader answers ONE
       list -- wrapped once more by @() around the call). #>
    param($Answer)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($x in @($Answer)) {
        if ($null -eq $x) { continue }
        if ($x -is [System.Collections.IDictionary] -or $x -is [string] -or -not ($x -is [System.Collections.IEnumerable])) { $out.Add($x); continue }
        foreach ($y in $x) { if ($null -ne $y) { $out.Add($y) } }
    }
    return , $out.ToArray()
}

function Test-RAGpsHasColumn {
    <# PURE. Whether -Row carries the column at all (KQL column_ifexists). #>
    param($Row, [Parameter(Mandatory)][string]$Name)
    if ($null -eq $Row) { return $false }
    if ($Row -is [System.Collections.IDictionary]) { return $Row.Contains($Name) }
    return ($null -ne $Row.PSObject.Properties[$Name])
}

function ConvertTo-RAGpsKqlString {
    <# PURE. KQL tostring(): null -> ""; a bool -> true / false; a number in the invariant form; an array / bag -> its JSON. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return '' }
    if ($Value -is [string]) { return $Value }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [System.IFormattable] -and -not ($Value -is [datetime])) { return $Value.ToString($null, [System.Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [System.Collections.IEnumerable]) { return (ConvertTo-Json -InputObject @($Value) -Compress -Depth 8) }
    return [string]$Value
}

function ConvertTo-RAGpsArray {
    <# PURE. A dynamic array as a lookup row carries it (Log Analytics hands dynamic values as their JSON text; a hunting
       answer as an array) -> object[]; null / empty text -> $null (KQL null). A JSON value that is not an array -> $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [string]) {
        $t = $Value.Trim()
        if ($t -eq '' -or $t -eq 'null' -or -not $t.StartsWith('[')) { return $null }
        $a = ConvertFrom-Json -InputObject $t
        return , ([object[]]@($a | ForEach-Object { $_ }))
    }
    if ($Value -is [System.Collections.IDictionary]) { return $null }
    if ($Value -is [System.Collections.IEnumerable]) { return , ([object[]]@($Value | ForEach-Object { $_ })) }
    return $null
}

function ConvertTo-RAGpsInt {
    <# PURE. KQL toint(): null / empty / not a number -> $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [int]) { return $Value }
    if ($Value -is [bool]) { if ($Value) { return 1 } else { return 0 } }
    $s = ([string]$Value).Trim()
    if ($s -eq '') { return $null }
    $d = 0.0
    if ([double]::TryParse($s, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return [int][Math]::Truncate($d) }
    if ($s -eq 'true') { return 1 }
    if ($s -eq 'false') { return 0 }
    return $null
}

function ConvertTo-RAGpsDouble {
    <# PURE. A real as a row carries it -> [double]; null / empty / not a number -> $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [double]) { return $Value }
    $d = 0.0
    if ([double]::TryParse(([string]$Value).Trim(), [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$d)) { return $d }
    return $null
}

function ConvertTo-RAGpsBool {
    <# PURE. A bool as a lookup row carries it (true / false text, or a bool); anything else -> $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [bool]) { return $Value }
    $s = ([string]$Value).Trim().ToLowerInvariant()
    if ($s -in 'true', '1') { return $true }
    if ($s -in 'false', '0') { return $false }
    return $null
}

function Test-RAGpsEmpty {
    <# PURE. KQL isempty() on a string: null or "". #>
    param($Value)
    return ($null -eq $Value -or $Value -is [System.DBNull] -or ([string]$Value) -eq '')
}

function Get-RAGpsSortedSet {
    <# PURE. KQL make_set over -Values (an empty string is a value; a null is not), in ordinal order (the stored order is
       then the same every run -- the query engine's order is the order it met them in). #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Values)
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($v in @($Values)) { if ($null -ne $v -and -not ($v -is [System.DBNull])) { [void]$set.Add([string]$v) } }
    $arr = New-Object 'string[]' $set.Count
    $set.CopyTo($arr)
    [System.Array]::Sort($arr, [System.StringComparer]::Ordinal)
    return , ([object[]]$arr)
}

function Get-RAGpsSeverity {
    <# PURE. The query's SecuritySeverity case() over the highest CVSS (null -> "Low", as case() falls through). #>
    param($Cvss)
    if ($null -eq $Cvss) { return 'Low' }
    $c = [double]$Cvss
    if ($c -ge 9.0) { return 'Very High' }
    if ($c -ge 7.0) { return 'High' }
    if ($c -ge 5.0) { return 'Medium-High' }
    if ($c -ge 3.0) { return 'Medium' }
    return 'Low'
}

function Get-RAGpsTierLevel {
    <# PURE. The query's CriticalityTierLevel case(). #>
    param($Tier)
    if ($null -eq $Tier) { return '' }
    switch ([int]$Tier) { 0 { return 'Critical - tier 0' } 1 { return 'High - tier 1' } 2 { return 'Medium - tier 2' } }
    return 'Low - tier 3'
}

function Get-RAGpsEntryVector {
    <# PURE. The Detailed query's EntryVector case() over the device edge (=~: case-insensitive) and the first hop's label
       (==: case-sensitive). #>
    param([AllowEmptyString()][AllowNull()][string]$DeviceEdge, [AllowEmptyString()][AllowNull()][string]$FirstHopLabel)
    $e = [string]$DeviceEdge; $l = [string]$FirstHopLabel
    switch (Get-RAGpsDeviceEdgeClass -DeviceEdge $e) {
        1 { $k = Get-RAGpsKnownSecretIndex -Label $l; if ($k -gt 0) { return [string]$script:RAGpsKnownSecret[$k - 1][1] }; return ('Other secret: ' + $l) }
        2 { return 'Owner / cached credential' }
        3 { return 'Interactive logon' }
    }
    return $e
}

# the query's known secret kinds (its EntryVector case(), == : case-sensitive), in order -- the slice statement numbers them
$script:RAGpsKnownSecret = @(
    @('entra-userCookie', 'Entra session cookie'), @('azure-active-directory-app-secret', 'AAD app secret'),
    @('azure-active-directory-user-credentials', 'Cached AAD user credentials'), @('azure-storage-shared-access-signature', 'SAS token'),
    @('azure-storage-connection-string', 'Storage connection string'), @('azure-database-connection-string', 'DB connection string'),
    @('azure-app-configuration-key', 'App Configuration key'), @('github-personal-access-token', 'GitHub PAT'),
    @('openai-api-key', 'OpenAI API key'), @('user-azure-cli-secret', 'Cached Azure CLI token'))

function Get-RAGpsDeviceEdgeClass {
    <# PURE. The query's EntryVector case() over the device edge (=~: .NET OrdinalIgnoreCase): 1 contains, 2 has
       credentials of, 3 frequently logged in by, 0 another text. #>
    param([AllowEmptyString()][AllowNull()][string]$DeviceEdge)
    $e = [string]$DeviceEdge; $oi = [System.StringComparison]::OrdinalIgnoreCase
    if ([string]::Equals($e, 'contains', $oi)) { return 1 }
    if ([string]::Equals($e, 'has credentials of', $oi)) { return 2 }
    if ([string]::Equals($e, 'frequently logged in by', $oi)) { return 3 }
    return 0
}

function Get-RAGpsKnownSecretIndex {
    <# PURE. The position (1..10) of -Label among the query's known secret kinds (==: .NET Ordinal); 0 = none. #>
    param([AllowEmptyString()][AllowNull()][string]$Label)
    for ($k = 0; $k -lt $script:RAGpsKnownSecret.Count; $k++) { if ([string]::Equals([string]$script:RAGpsKnownSecret[$k][0], [string]$Label, [System.StringComparison]::Ordinal)) { return ($k + 1) } }
    return 0
}

function Test-RAGpsStorageLabel {
    <# PURE. Whether a target label is the storage-account label (Get-RAGpsTargetType: .NET OrdinalIgnoreCase). #>
    param([AllowEmptyString()][AllowNull()][string]$Label)
    return [string]::Equals([string]$Label, 'microsoft.storage/storageaccounts', [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-RAGpsTargetType {
    <# PURE. TargetType and AttackPathName of the query, from the target's label. #>
    param([AllowEmptyString()][AllowNull()][string]$TargetLabel)
    if (Test-RAGpsStorageLabel -Label $TargetLabel) {
        return @{ Type = 'Storage account'; Name = 'Device with high severity vulnerabilities allows lateral movement to Azure storage account' }
    }
    return @{ Type = 'Azure resource'; Name = 'Device with high severity vulnerabilities allows lateral movement to Azure resource' }
}

function Get-RAGpsRowSplitPart {
    <# PURE. Which part of -RowCount a row is in when a slice is split by row: a lossless partition of the slice's rows (the
       same row is always in the same part) -- the row's values in order, SHA-256, its first 4 bytes, modulo. #>
    param([Parameter(Mandatory)]$Row, [long]$RowCount = 1)
    if ($RowCount -le 1) { return 0L }
    $sb = New-Object System.Text.StringBuilder
    foreach ($p in $Row.PSObject.Properties) { [void]$sb.Append((ConvertTo-RAGpsKqlString $p.Value)).Append([char]31) }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($sb.ToString())) } finally { $sha.Dispose() }
    $v = ([long]$h[0] -shl 24) -bor ([long]$h[1] -shl 16) -bor ([long]$h[2] -shl 8) -bor [long]$h[3]
    return ($v % $RowCount)
}

function Get-RAGpsHex {
    <# PURE. SHA-256 (hex, lower case) of a text. #>
    param([AllowEmptyString()][AllowNull()][string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes([string]$Text)) } finally { $sha.Dispose() }
    return (([System.BitConverter]::ToString($h)) -replace '-', '').ToLowerInvariant()
}

# ------------------------------------------------------------------------------------------------------------------
#  THE WEIGHTS (the engine's generated block, read back and checked against its generator)
# ------------------------------------------------------------------------------------------------------------------
function ConvertFrom-RAGpsWeightBlock {
    <#
        PURE. The weighted-factor block the engine wrote into the query (Build-WeightedFactorsKql) read back into its config:
        @{ Combine; MaxMultiplier; Fields = @( @{ field; valueMap; default } ) }. $null when the text is not a block that
        generator writes. The caller builds the block again from this config and compares it with the text -- only an exact
        match is used (a block this cannot read back is never guessed at).
    #>
    param([AllowEmptyString()][string]$Block)
    $lines = @(([string]$Block -replace "`r", '') -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
    $fields = New-Object System.Collections.Generic.List[object]
    $expr = $null
    $i = 0
    while ($i -lt $lines.Count) {
        $ln = $lines[$i]
        $m = [regex]::Match($ln, '^\| extend RF_W_(?<safe>[A-Za-z0-9_]+) = case\($')
        if ($m.Success) {
            $map = [ordered]@{}; $field = $null; $def = $null; $i++
            while ($i -lt $lines.Count) {
                $c = [regex]::Match($lines[$i], '^tolower\(trim\(" ", tostring\(column_ifexists\("(?<f>[^"]*)", ""\)\)\)\) == "(?<v>(?:[^"\\]|\\.)*)", (?<m>-?\d+),$')
                if ($c.Success) {
                    if ($null -eq $field) { $field = $c.Groups['f'].Value } elseif ($field -ne $c.Groups['f'].Value) { return $null }
                    $map[($c.Groups['v'].Value -replace '\\"', '"')] = [int]$c.Groups['m'].Value
                    $i++; continue
                }
                $d = [regex]::Match($lines[$i], '^(?<d>-?\d+)$')
                if ($d.Success -and $i + 1 -lt $lines.Count -and $lines[$i + 1] -eq ')') { $def = [int]$d.Groups['d'].Value; $i += 2; break }
                return $null
            }
            if ($null -eq $field -or $null -eq $def -or $map.Count -eq 0) { return $null }
            $vm = New-Object psobject
            foreach ($k in $map.Keys) { $vm | Add-Member -NotePropertyName $k -NotePropertyValue $map[$k] -Force }
            $fields.Add([pscustomobject]@{ field = $field; valueMap = $vm; default = $def })
            continue
        }
        $f = [regex]::Match($ln, '^\| extend RiskScore_Weight_Factor = (?<e>.+)$')
        if ($f.Success) { $expr = $f.Groups['e'].Value }
        $i++
    }
    if ($null -eq $expr) { return $null }
    $max = 0.0
    $cap = [regex]::Match($expr, '^min_of\((?<c>-?\d+), (?<x>.+)\)$')
    if ($cap.Success) { $max = [double]$cap.Groups['c'].Value; $expr = $cap.Groups['x'].Value }
    $combine = 'product'
    if ($expr.StartsWith('max_of(100,')) { $combine = 'max' }
    elseif ($expr.StartsWith('100 + (')) { $combine = 'sum-of-deltas' }
    return [pscustomobject]@{ Path = ''; Engine = ''; Combine = $combine; MaxMultiplier = $max; Fields = $fields.ToArray() }
}

function Get-RAGpsWeightPlan {
    <# PURE. -Config's fields made ready once for many rows (#1275 rest): per field its value map as ONE ordinal lookup of
       the lower-cased names, the first name of a lower-cased spelling kept (the order Get-RAGpsWeight reads them in). A
       value is converted only when a row meets it, its default only when a row needs it -- as before. #>
    param($Config)
    $fields = New-Object System.Collections.Generic.List[object]
    if ($null -ne $Config) {
        foreach ($f in @($Config.Fields)) {
            $map = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
            if ($null -ne $f -and $null -ne $f.valueMap) { foreach ($q in $f.valueMap.PSObject.Properties) { $k = ([string]$q.Name).ToLowerInvariant(); if (-not $map.ContainsKey($k)) { $map[$k] = $q.Value } } }
            $fields.Add(@{ Field = [string]$f.field; Map = $map; Default = $(if ($null -ne $f) { $f.default } else { $null }) })
        }
    }
    return @{ Config = $Config; Fields = $fields.ToArray() }
}

function Get-RAGpsWeight {
    <# PURE. RiskScore_Weight_Factor (= RiskFactor_Weight) and RiskScore_Weight_Detailed of one row, as the generated KQL
       computes them (Build-WeightedFactorsKql): per field tolower(trim(" ", tostring(column_ifexists(field, "")))) looked up
       in its value map (else its default), combined in whole numbers (product / max / sum-of-deltas, then the cap); the
       detail names each field whose multiplier is not 100. -Plan (Get-RAGpsWeightPlan of -Config) for many rows; -Over:
       the row's columns set over -Row (a column -Over holds is read there, every other one from -Row). #>
    param([Parameter(Mandatory)]$Row, $Config, $Plan, $Over)
    if ($null -eq $Plan) { $Plan = Get-RAGpsWeightPlan -Config $Config } else { $Config = $Plan.Config }
    if ($null -eq $Config -or @($Config.Fields).Count -eq 0) { return @{ Factor = [long]100; Detailed = '' } }
    $mults = New-Object System.Collections.Generic.List[long]
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($f in $Plan.Fields) {
        $field = $f.Field
        $raw = ''
        if ($null -ne $Over -and (Test-RAGpsHasColumn -Row $Over -Name $field)) { $raw = ConvertTo-RAGpsKqlString (Get-RAGpsValue -Row $Over -Name $field) }
        elseif (Test-RAGpsHasColumn -Row $Row -Name $field) { $raw = ConvertTo-RAGpsKqlString (Get-RAGpsValue -Row $Row -Name $field) }
        $key = $raw.Trim(' ').ToLowerInvariant()
        $m = $null; $hit = $null
        if ($f.Map.TryGetValue($key, [ref]$hit)) { $m = [long][int]([double]$hit) }
        if ($null -eq $m) {
            $def = 100.0
            if ($null -ne $f.Default -and -not [string]::IsNullOrWhiteSpace([string]$f.Default)) { $def = [double]$f.Default }
            $m = [long][int]$def
        }
        $mults.Add($m)
        if ($m -ne 100) { $parts.Add(('{0}={1}' -f $field, $raw)) }
    }
    $n = $mults.Count
    $x = [long]100
    switch ([string]$Config.Combine) {
        'max' { foreach ($m in $mults) { if ($m -gt $x) { $x = $m } } }
        'sum-of-deltas' { foreach ($m in $mults) { $x += ($m - 100) } }
        default {
            if ($n -eq 1) { $x = $mults[0] }
            elseif ($n -gt 1) {
                $prod = [System.Numerics.BigInteger]::One; foreach ($m in $mults) { $prod = $prod * [System.Numerics.BigInteger]$m }
                $div = [System.Numerics.BigInteger]::Pow([System.Numerics.BigInteger]100, $n - 1)
                $x = [long][System.Numerics.BigInteger]::Divide($prod, $div)   # whole-number division, toward zero (as KQL long / long)
            }
        }
    }
    if ([double]$Config.MaxMultiplier -gt 0) { $cap = [long][int]([double]$Config.MaxMultiplier); if ($cap -lt $x) { $x = $cap } }
    return @{ Factor = [long]$x; Detailed = ($parts -join ';') }
}

# ------------------------------------------------------------------------------------------------------------------
#  THE QUERY SHAPE -- is THIS the query the port was written for, and what does it ask?
# ------------------------------------------------------------------------------------------------------------------
# SHA-256 of the report query's text with the parts the engine writes per run taken out (Get-RAGpsShapeText): a locked query
# that changes, or a customer's own query of the same name, is not the one this port reproduces -- it runs as before.
# tests\pester\SIv3-RaGraphStage.Tests.ps1 pins these against the locked query file.
$script:RAGpsShapeHash = @{
    Detailed = 'bbe928d4981732696213f7e9656edfd0bfa7f8f9cf7710e65ababb87732915d5'
    Summary  = '42f9f80c4b169900bf1c556556e263f6d89fbc0dd4d93fd0c07369848ef51c49'
}
$script:RAGpsMatchLine = '| graph-match (Device)-[devEdge]->(CredOrIdent)-[bridge*0..3]->(Principal)-[role]->(RoleScope)-[inherit*0..2]->(AzureAsset)'
# the columns a vulnerable-device row carries where the engine's slice filter reads its key (ExposureGraphNodes + the lets)
$script:RAGpsVdColumns = @('NodeId', 'NodeLabel', 'NodeName', 'Categories', 'NodeProperties', 'EntityIds', '_ids', 'MdeDeviceId', 'DeviceKey')

function Get-RAGpsRegion {
    <# PURE. The text between two markers (both left out), or $null. #>
    param([AllowEmptyString()][string]$Text, [string]$Begin, [string]$End)
    $a = $Text.IndexOf($Begin); if ($a -lt 0) { return $null }
    $b = $Text.IndexOf($End, $a + $Begin.Length); if ($b -lt 0) { return $null }
    return $Text.Substring($a + $Begin.Length, $b - $a - $Begin.Length)
}

function Get-RAGpsShapeText {
    <# PURE. The query text with what the engine writes per run replaced by a mark (the scope block, the CI lookups, the slice
       filter, the weights), the data-out comment block left out whole, the // comments out and the white space folded.
       #1303: the engine takes the data-out block out of every query before it sends it (Remove-RAOutBlock,
       Invoke-RiskAnalysis.ps1) -- so the block is dropped here too, and the catalog's text (with it) and the text a slice
       sends (without it) have the same shape. A mark for it made every real slice "not the one this port was written for". #>
    param([AllowEmptyString()][string]$Query)
    $q = ([string]$Query) -replace "`r", ''
    foreach ($pair in @(@('//__SI_SCOPE_BEGIN__', '//__SI_SCOPE_END__'), @('//__SI_CI_LINK_BEGIN__', '//__SI_CI_LINK_END__'), @('//__SI_CI_PEER_BEGIN__', '//__SI_CI_PEER_END__'),
                        @('//__BUCKET_FILTER_BEGIN__', '//__BUCKET_FILTER_END__'), @('//__WEIGHTED_FACTORS_BEGIN__', '//__WEIGHTED_FACTORS_END__'), @('//__SI_OUT_BEGIN__', '//__SI_OUT_END__'))) {
        $a = $q.IndexOf($pair[0], [StringComparison]::Ordinal)
        if ($a -lt 0) { continue }
        $b = $q.IndexOf($pair[1], $a, [StringComparison]::Ordinal)
        if ($b -lt 0) { continue }
        $mark = if ($pair[0] -eq '//__SI_OUT_BEGIN__') { ' ' } else { ' <' + $pair[0].Substring(4).Trim('_') + '> ' }
        $q = $q.Substring(0, $a) + $mark + $q.Substring($b + $pair[1].Length)
    }
    $q = [regex]::Replace($q, '(?m)//[^\n]*$', '')
    return ([regex]::Replace($q, '\s+', ' ').Trim())
}

function Get-RAGpsShapeHash {
    <# PURE. SHA-256 (hex) of Get-RAGpsShapeText. #>
    param([AllowEmptyString()][string]$Query)
    return (Get-RAGpsHex -Text (Get-RAGpsShapeText -Query $Query))
}

function Get-RAGpsMapVersion {
    <# PURE. One hash of everything that decides what the run's map in SQL holds: the two questions it was built for, the two
       reads and the statements that store and walk it. The producer writes it in the run's manifest; a worker uses the map
       only when its own is the same (Set-RAGpsWorkerMap) -- during an update the two can be of different versions. #>
    $sql = Get-RAGpsSql
    $parts = @([string]$script:RAGpsShapeHash.Detailed, [string]$script:RAGpsShapeHash.Summary, (Get-RAGpsNodeKql), (Get-RAGpsEdgeKql), [string]$sql.Nodes, [string]$sql.Edges, [string]$sql.Pick, [string]$sql.Walk)
    # the white space folded: the line ends of the file say nothing about the map
    return (Get-RAGpsHex -Text (@($parts | ForEach-Object { [regex]::Replace([string]$_, '\s+', ' ').Trim() }) -join "`n"))
}

function Set-RAGpsWorkerMap {
    <# A queue worker takes over what its producer says of the run's map (-Stage = the manifest's GraphStage): loaded by the
       same version = used; loaded by another one, or by one that does not say which (an older manifest) = NOT used, and the
       reports that need it are not complete and keep their last complete result, as when it was not loaded at all; failed =
       the producer's reason. #>
    param([Parameter(Mandatory)][string]$RunKey, $Stage)
    if (-not $Stage) { return }
    if ([string]$Stage['State'] -eq 'failed') { $script:RAGpsSetFailed = [string]$Stage['Error']; return }
    if ([string]$Stage['State'] -ne 'loaded') { return }
    if ([string]$Stage['Shape'] -cne (Get-RAGpsMapVersion)) {
        $script:RAGpsSetFailed = 'a lookup this report needs could not be read -- the attack-path graph of this run was loaded by another version of SecurityInsight than the one this worker runs'
        if (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue) { Write-Warn2 ('{0}. The attack-path reports from vulnerable devices to Azure that this worker makes are not complete this run and keep their last complete result' -f $script:RAGpsSetFailed) }
        return
    }
    $script:RAGpsSet = @{ RunKey = $RunKey; RunNo = [int]$Stage['RunNo']; Nodes = [long]$Stage['Nodes']; Edges = [long]$Stage['Edges'] }
}

function Get-RAGpsQueryShape {
    <#
        PURE. What one hunting call of the report asks, read from its text: @{ Ok; Why; Grain; Count; Index; RowCount;
        RowIndex; Kind ('rows' | 'count' | 'groups'); GroupColumns; Weights; FinalIds; Body }. Ok = $false (with Why) when
        it is not exactly the query this port reproduces -- it then runs as before. What the engine adds after the report,
        in its order: [the excluded configuration ids][a row split][a count].
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Query)
    $r = @{ Ok = $false; Why = ''; Grain = ''; Count = 1L; Index = 0L; RowCount = 1L; RowIndex = 0L; Kind = 'rows'; GroupColumns = @(); Weights = $null; FinalIds = @(); Body = '' }
    if ($Query.IndexOf($script:RAGpsMatchLine) -lt 0) { $r.Why = 'not the attack-path query'; return $r }
    $q = ($Query -replace "`r", '').TrimEnd().TrimEnd(';').TrimEnd()
    $m = [regex]::Match($q, '\n\| project SIGroupHash = hash_sha256\(tolower\((?<e>.+)\)\)\n\| distinct SIGroupHash$')
    if ($m.Success) {
        $r.Kind = 'groups'
        $r.GroupColumns = @([regex]::Matches($m.Groups['e'].Value, 'tostring\((?<c>[A-Za-z_][A-Za-z0-9_]*)\)') | ForEach-Object { $_.Groups['c'].Value })
        if ($r.GroupColumns.Count -eq 0) { $r.Why = 'a group count this port does not read'; return $r }
        $q = $q.Substring(0, $m.Index).TrimEnd()
    } elseif ($q -match '\n\| count$') {
        $r.Kind = 'count'; $q = $q.Substring(0, $q.Length - '| count'.Length).TrimEnd()
    }
    $m = [regex]::Match($q, '\n\| where \(tolong\(strcat\("0x", substring\(hash_sha256\(tostring\(pack_all\(\)\)\), 0, 8\)\)\) % (?<n>\d+)\) == (?<i>\d+)$')
    if ($m.Success) { $r.RowCount = [long]$m.Groups['n'].Value; $r.RowIndex = [long]$m.Groups['i'].Value; $q = $q.Substring(0, $m.Index).TrimEnd() }
    $m = [regex]::Match($q, '\n\| where not\(tostring\(column_ifexists\("ConfigurationId", ""\)\) in \(dynamic\((?<ids>\[.*\])\)\)\)$')
    if ($m.Success) {
        try { $r.FinalIds = @(ConvertFrom-Json -InputObject $m.Groups['ids'].Value | ForEach-Object { [string]$_ }) } catch { $r.Why = 'the excluded configuration ids could not be read'; return $r }
        $q = $q.Substring(0, $m.Index).TrimEnd()
    }
    if ($q -match '\|\s*count\s*$' -or $q -match 'pack_all\(\)') { $r.Why = 'a form of the query this port does not answer'; return $r }
    $bf = Get-RAGpsRegion -Text $q -Begin '//__BUCKET_FILTER_BEGIN__' -End '//__BUCKET_FILTER_END__'
    if ($null -eq $bf) { $r.Why = 'no slice filter'; return $r }
    $bft = $bf.Trim()
    if ($bft -ne '| where 1 == 1') {
        $fm = [regex]::Match($bft, '(?s)^\| extend __bucket_key = coalesce\(\s*(?<cols>.*?)\s*\)\s*\| where isnotempty\(__bucket_key\)\s*\| extend __bucket = tolong\(strcat\("0x", substring\(hash_sha256\(__bucket_key\), 0, 8\)\)\) % (?<n>\d+)\s*\| where __bucket == (?<i>\d+)$')
        if (-not $fm.Success) { $r.Why = 'a slice filter this port does not read'; return $r }
        $cols = @([regex]::Matches($fm.Groups['cols'].Value, "tostring\(column_ifexists\('(?<c>[^']+)',''\)\)") | ForEach-Object { $_.Groups['c'].Value })
        $at = [Array]::IndexOf([string[]]$cols, 'DeviceKey')
        if ($at -lt 0) { $r.Why = 'the slices are not cut on the device key'; return $r }
        for ($k = 0; $k -lt $at; $k++) { if ($script:RAGpsVdColumns -contains $cols[$k]) { $r.Why = ('the slices are cut on {0}, not the device key' -f $cols[$k]); return $r } }
        $r.Count = [long]$fm.Groups['n'].Value; $r.Index = [long]$fm.Groups['i'].Value
        if ($r.Count -lt 1 -or $r.Index -lt 0 -or $r.Index -ge $r.Count) { $r.Why = 'a slice filter this port does not read'; return $r }
    }
    $wb = Get-RAGpsRegion -Text $q -Begin '//__WEIGHTED_FACTORS_BEGIN__' -End '//__WEIGHTED_FACTORS_END__'
    if ($null -eq $wb) { $r.Why = 'no weights block'; return $r }
    $cfg = ConvertFrom-RAGpsWeightBlock -Block $wb
    if ($null -eq $cfg -or -not (Get-Command -Name Build-WeightedFactorsKql -ErrorAction SilentlyContinue)) { $r.Why = 'weights this port does not read'; return $r }
    $again = (Build-WeightedFactorsKql -Config $cfg) -replace "`r", ''
    if ([regex]::Replace($again, '\s+', ' ').Trim() -ne [regex]::Replace(($wb -replace "`r", ''), '\s+', ' ').Trim()) { $r.Why = 'weights this port does not read'; return $r }
    $r.Weights = $cfg
    $h = Get-RAGpsShapeHash -Query $q
    foreach ($g in 'Detailed', 'Summary') { if ($h -eq [string]$script:RAGpsShapeHash[$g]) { $r.Grain = $g } }
    if (-not $r.Grain) { $r.Why = 'the query is not the one this port was written for'; return $r }
    $r.Body = $q
    $r.Ok = $true
    return $r
}

# ------------------------------------------------------------------------------------------------------------------
#  SQL
# ------------------------------------------------------------------------------------------------------------------
function Get-RAGpsSql {
    <# PURE. The fixed statements (every value a parameter). Walk: credential / identity -> principal (0..3 steps, walks:
       a node may be revisited, as the query engine does; only nodes from which a node with a "has role on" edge can still
       be reached in the steps left are kept -- that never drops a path) and role scope -> Azure target (0..2 steps) with
       the query's target test: a microsoft.* resource (not resources/ or authorization/), whatever scope the role is on. #>
    $tables = @('RaGraphRun', 'RaGraphNode', 'RaGraphEdge', 'RaGraphCP', 'RaGraphST')
    $del = { param($t) "SET @n = 1; WHILE @n > 0 BEGIN DELETE TOP (50000) FROM sidata.$t WHERE RunNo IN (SELECT RunNo FROM @old); SET @n = @@ROWCOUNT; END;" }
    @{
        Exists = ("SELECT CASE WHEN " + (($tables | ForEach-Object { "OBJECT_ID('sidata.$_') IS NOT NULL" }) -join ' AND ') + " THEN 1 ELSE 0 END;")
        # an earlier run of this grain (a run that stopped half way), this run's own earlier attempt, anything older than two
        # days, and rows whose run row is gone -- in batches
        Sweep  = @"
SET NOCOUNT ON;
DECLARE @old TABLE (RunNo INT PRIMARY KEY);
INSERT @old (RunNo) SELECT RunNo FROM sidata.RaGraphRun WHERE RunKey = @RunKey OR Grain = @Grain OR CreatedAt < DATEADD(day, -2, SYSUTCDATETIME());
INSERT @old (RunNo) SELECT x.RunNo FROM (SELECT RunNo FROM sidata.RaGraphNode UNION SELECT RunNo FROM sidata.RaGraphEdge UNION SELECT RunNo FROM sidata.RaGraphCP UNION SELECT RunNo FROM sidata.RaGraphST) AS x
    WHERE NOT EXISTS (SELECT 1 FROM sidata.RaGraphRun AS r WHERE r.RunNo = x.RunNo) AND NOT EXISTS (SELECT 1 FROM @old AS o WHERE o.RunNo = x.RunNo);
DECLARE @n INT;
$(& $del 'RaGraphEdge')
$(& $del 'RaGraphNode')
$(& $del 'RaGraphCP')
$(& $del 'RaGraphST')
DELETE FROM sidata.RaGraphRun WHERE RunNo IN (SELECT RunNo FROM @old);
SELECT COUNT(*) FROM @old;
"@
        Begin  = "INSERT sidata.RaGraphRun (RunKey, Grain) VALUES (@RunKey, @Grain); SELECT CAST(SCOPE_IDENTITY() AS int);"
        Nodes  = @"
INSERT sidata.RaGraphNode (RunNo, K, Fl, NodeId, NodeName, NodeLabel, DeviceKey, Bh, Cvss, RiskFactorSet)
SELECT CONVERT(int, @RunNo), CONVERT(binary(16), j.K, 2), j.Fl, j.NodeId, j.NodeName, j.NodeLabel, j.DeviceKey, j.Bh, j.Cvss, j.Rf
FROM OPENJSON(@j) WITH (K varchar(32) '$.K', Fl int '$.Fl', NodeId nvarchar(max) '$.NodeId', NodeName nvarchar(max) '$.NodeName', NodeLabel nvarchar(max) '$.NodeLabel',
                        DeviceKey nvarchar(max) '$.DeviceKey', Bh bigint '$.Bh', Cvss float '$.Cvss', Rf nvarchar(max) '$.Rf' AS JSON) AS j;
SELECT @@ROWCOUNT;
"@
        Edges  = @"
INSERT sidata.RaGraphEdge (RunNo, S, T, L, Lt)
SELECT CONVERT(int, @RunNo), CONVERT(binary(16), j.S, 2), CONVERT(binary(16), j.T, 2), j.L, NULLIF(j.Lt, N'')
FROM OPENJSON(@j) WITH (S varchar(32) '$.S', T varchar(32) '$.T', L tinyint '$.L', Lt nvarchar(max) '$.Lt') AS j;
SELECT @@ROWCOUNT;
"@
        CountNodes = "SELECT COUNT_BIG(*) FROM sidata.RaGraphNode WHERE RunNo = CONVERT(int, @RunNo);"
        CountEdges = "SELECT COUNT_BIG(*) FROM sidata.RaGraphEdge WHERE RunNo = CONVERT(int, @RunNo);"
        # the one row of each node id the graph keeps (make-graph keeps one; the vulnerable-device row first, as the query's union)
        Pick   = @"
WITH n AS (SELECT Pk, rn = ROW_NUMBER() OVER (PARTITION BY K ORDER BY CASE WHEN (Fl & 16) = 16 THEN 0 ELSE 1 END, Seq) FROM sidata.RaGraphNode WHERE RunNo = CONVERT(int, @RunNo))
UPDATE n SET Pk = 1 WHERE rn = 1;
SELECT @@ROWCOUNT;
"@
        Walk   = @"
SET NOCOUNT ON;
DECLARE @r INT = CONVERT(int, @RunNo);
DELETE FROM sidata.RaGraphCP WHERE RunNo = @r;
DELETE FROM sidata.RaGraphST WHERE RunNo = @r;
CREATE TABLE #e (S BINARY(16) NOT NULL, T BINARY(16) NOT NULL, PRIMARY KEY (S, T));
INSERT #e (S, T) SELECT DISTINCT S, T FROM sidata.RaGraphEdge WHERE RunNo = @r;
CREATE TABLE #et (T BINARY(16) NOT NULL, S BINARY(16) NOT NULL, PRIMARY KEY (T, S));
INSERT #et (T, S) SELECT T, S FROM #e;
CREATE TABLE #r0 (X BINARY(16) NOT NULL PRIMARY KEY);
INSERT #r0 (X) SELECT DISTINCT S FROM sidata.RaGraphEdge WHERE RunNo = @r AND L = 1;
CREATE TABLE #r1 (X BINARY(16) NOT NULL PRIMARY KEY);
INSERT #r1 (X) SELECT X FROM #r0 UNION SELECT et.S FROM #r0 AS r JOIN #et AS et ON et.T = r.X;
CREATE TABLE #r2 (X BINARY(16) NOT NULL PRIMARY KEY);
INSERT #r2 (X) SELECT X FROM #r1 UNION SELECT et.S FROM #r1 AS r JOIN #et AS et ON et.T = r.X;
CREATE TABLE #r3 (X BINARY(16) NOT NULL PRIMARY KEY);
INSERT #r3 (X) SELECT X FROM #r2 UNION SELECT et.S FROM #r2 AS r JOIN #et AS et ON et.T = r.X;
CREATE TABLE #b0 (C BINARY(16) NOT NULL, X BINARY(16) NOT NULL, PRIMARY KEY (C, X));
INSERT #b0 (C, X)
SELECT DISTINCT e.T, e.T
FROM sidata.RaGraphEdge AS e
JOIN sidata.RaGraphNode AS d ON d.RunNo = @r AND d.K = e.S AND d.Pk = 1 AND (d.Fl & 16) = 16
JOIN sidata.RaGraphNode AS c ON c.RunNo = @r AND c.K = e.T AND c.Pk = 1 AND (c.Fl & 3) <> 0
JOIN #r3 AS q ON q.X = e.T
WHERE e.RunNo = @r AND e.L = 2;
CREATE TABLE #b1 (C BINARY(16) NOT NULL, X BINARY(16) NOT NULL, PRIMARY KEY (C, X));
INSERT #b1 (C, X) SELECT DISTINCT b.C, e.T FROM #b0 AS b JOIN #e AS e ON e.S = b.X JOIN #r2 AS q ON q.X = e.T;
CREATE TABLE #b2 (C BINARY(16) NOT NULL, X BINARY(16) NOT NULL, PRIMARY KEY (C, X));
INSERT #b2 (C, X) SELECT DISTINCT b.C, e.T FROM #b1 AS b JOIN #e AS e ON e.S = b.X JOIN #r1 AS q ON q.X = e.T;
CREATE TABLE #b3 (C BINARY(16) NOT NULL, X BINARY(16) NOT NULL, PRIMARY KEY (C, X));
INSERT #b3 (C, X) SELECT DISTINCT b.C, e.T FROM #b2 AS b JOIN #e AS e ON e.S = b.X JOIN #r0 AS q ON q.X = e.T;
INSERT sidata.RaGraphCP (RunNo, C, P)
SELECT @r, u.C, u.X FROM (SELECT C, X FROM #b0 UNION SELECT C, X FROM #b1 UNION SELECT C, X FROM #b2 UNION SELECT C, X FROM #b3) AS u JOIN #r0 AS q ON q.X = u.X;
DECLARE @cp BIGINT = @@ROWCOUNT;
CREATE TABLE #p (P BINARY(16) NOT NULL PRIMARY KEY);
INSERT #p (P) SELECT DISTINCT P FROM sidata.RaGraphCP WHERE RunNo = @r;
CREATE TABLE #s0 (S BINARY(16) NOT NULL, X BINARY(16) NOT NULL, PRIMARY KEY (S, X));
INSERT #s0 (S, X) SELECT DISTINCT e.T, e.T FROM sidata.RaGraphEdge AS e JOIN #p AS p ON p.P = e.S WHERE e.RunNo = @r AND e.L = 1;
CREATE TABLE #s1 (S BINARY(16) NOT NULL, X BINARY(16) NOT NULL, PRIMARY KEY (S, X));
INSERT #s1 (S, X) SELECT DISTINCT s.S, e.T FROM #s0 AS s JOIN #e AS e ON e.S = s.X;
CREATE TABLE #s2 (S BINARY(16) NOT NULL, X BINARY(16) NOT NULL, PRIMARY KEY (S, X));
INSERT #s2 (S, X) SELECT DISTINCT s.S, e.T FROM #s1 AS s JOIN #e AS e ON e.S = s.X;
INSERT sidata.RaGraphST (RunNo, S, T)
SELECT @r, u.S, u.X
FROM (SELECT S, X FROM #s0 UNION SELECT S, X FROM #s1 UNION SELECT S, X FROM #s2) AS u
JOIN sidata.RaGraphNode AS t ON t.RunNo = @r AND t.K = u.X AND t.Pk = 1 AND (t.Fl & 4) = 4
WHERE (t.Fl & 128) = 128;
DECLARE @st BIGINT = @@ROWCOUNT;
SELECT Cp = @cp, St = @st;
"@
        Ready  = "UPDATE sidata.RaGraphRun SET State = N'ready', Nodes = CONVERT(bigint, @Nodes), Edges = CONVERT(bigint, @Edges) WHERE RunNo = CONVERT(int, @RunNo); SELECT @@ROWCOUNT;"
        Drop   = @"
SET NOCOUNT ON;
DECLARE @old TABLE (RunNo INT PRIMARY KEY); INSERT @old (RunNo) VALUES (CONVERT(int, @RunNo));
DECLARE @n INT;
$(& $del 'RaGraphEdge')
$(& $del 'RaGraphNode')
$(& $del 'RaGraphCP')
$(& $del 'RaGraphST')
DELETE FROM sidata.RaGraphRun WHERE RunNo IN (SELECT RunNo FROM @old);
SELECT 1;
"@
    }
}

function Get-RAGpsSliceSql {
    <#
        PURE. One report slice's rows, built in SQL on ONE connection (the slice's devices are kept in #temp tables between
        the reads -- the 'session' mode of the data seam): -Count / -Index = the engine's slice of the device key (the hash
        it cuts on, Bh), 1 / 0 = all. Every value is a whole number written into the text (a session batch runs without
        parameters).
          Build    the slice's devices, their (device, credential / identity, principal, scope, target) rows (#x), the node
                   row the graph keeps for every key in them (#n), and the distinct device edge texts (#lt) and node labels
                   (#lb) of the slice, each with a number
          Classes  those distinct texts: the query's case rules are applied to each of them ONCE, by the same .NET string
                   comparisons as before (Get-RAGpsClassApplySql writes the answers back as whole numbers) -- SQL only ever
                   compares a text EXACTLY (binary collation and the same byte length: SQL's = ignores trailing spaces)
          Paths    #1275 (rest): Detailed -- one FINISHED row per device and target: the device and the target, the five
                   sets of the query's summarize (entry vectors, device edges, credentials, first-hop labels, reached
                   identities: each value once, exactly, sent length-prefixed so that any character comes through), the role
                   scope picked for the row (the lowest name, then label, then key: the same scope every run -- the query's
                   take_any may give any of them) and whether a principal is a vulnerable device of another slice; in the
                   order device key, target key
          PathsSummary  Summary -- one row per device, target, first-hop label and device edge (each pair exactly once)
          Enrich   the slice's vulnerable-device rows of those devices (the query's _DeviceEnrichment join)
        Only the ORDINAL ORDER of each set is left to the caller (ConvertFrom-RAGpsSetText: .NET's ordinal sort, as
        before) -- SQL's binary order is not .NET's for characters outside the basic plane.
    #>
    param([Parameter(Mandatory)][int]$RunNo, [long]$Count = 1, [long]$Index = 0)
    $r = [int]$RunNo; $n = [long][Math]::Max(1, $Count); $i = [long]$Index
    $bin = 'COLLATE Latin1_General_100_BIN2'
    # one set value, length-prefixed ("<UTF-16 length>:<text>"): no separator can collide with a value
    $enc = { param($v) "CONVERT(NVARCHAR(MAX), CONCAT(DATALENGTH($v) / 2, N':', $v))" }
    # one column of a finished path row, packed the same way (the row is ONE text: the data seam reads one value, not
    # fifteen); the value is made NVARCHAR first (a VARCHAR's byte length is not its UTF-16 length); a NULL is '0:'
    $pk = { param($v) "CONCAT(DATALENGTH(ISNULL(CONVERT(NVARCHAR(MAX), $v), N'')) / 2, N':', ISNULL(CONVERT(NVARCHAR(MAX), $v), N''))" }
    $other = '0'
    if ($n -gt 1) { $other = "MAX(CASE WHEN pn.K IS NOT NULL AND (pn.Fl & 16) = 16 AND (pn.Fl & 7) = 0 AND (pn.Bh IS NULL OR pn.Bh % $n <> $i) THEN 1 ELSE 0 END)" }
    # the query's EntryVector case() over (the device edge's class, the first hop's label): the classes come from Classes
    # (Kv = the position of the first hop's label in $script:RAGpsKnownSecret, 0 = none; Ev = Get-RAGpsDeviceEdgeClass)
    $kv = New-Object System.Text.StringBuilder
    for ($k = 0; $k -lt $script:RAGpsKnownSecret.Count; $k++) { [void]$kv.Append(' WHEN ').Append($k + 1).Append(" THEN CONVERT(NVARCHAR(MAX), N'").Append(([string]$script:RAGpsKnownSecret[$k][1]).Replace("'", "''")).Append("')") }
    $ev = "CASE lt.Ev WHEN 1 THEN CASE lb.Kv$($kv.ToString()) ELSE CONVERT(NVARCHAR(MAX), N'Other secret: ') + (lb.Lb COLLATE DATABASE_DEFAULT) END" +
          " WHEN 2 THEN CONVERT(NVARCHAR(MAX), N'Owner / cached credential') WHEN 3 THEN CONVERT(NVARCHAR(MAX), N'Interactive logon') ELSE CONVERT(NVARCHAR(MAX), lt.Lt COLLATE DATABASE_DEFAULT) END"
    @{
        Build = @"
SET NOCOUNT ON;
IF OBJECT_ID('tempdb..#x') IS NOT NULL DROP TABLE #x;
IF OBJECT_ID('tempdb..#dc') IS NOT NULL DROP TABLE #dc;
IF OBJECT_ID('tempdb..#d') IS NOT NULL DROP TABLE #d;
IF OBJECT_ID('tempdb..#n') IS NOT NULL DROP TABLE #n;
IF OBJECT_ID('tempdb..#lt') IS NOT NULL DROP TABLE #lt;
IF OBJECT_ID('tempdb..#lb') IS NOT NULL DROP TABLE #lb;
IF OBJECT_ID('tempdb..#pc') IS NOT NULL DROP TABLE #pc;
CREATE TABLE #d (K BINARY(16) NOT NULL PRIMARY KEY);
INSERT #d (K) SELECT DISTINCT K FROM sidata.RaGraphNode WHERE RunNo = $r AND Bh IS NOT NULL AND Bh % $n = $i;
CREATE TABLE #dc (D BINARY(16) NOT NULL, C BINARY(16) NOT NULL, Lt NVARCHAR(4000) COLLATE Latin1_General_100_BIN2 NOT NULL, I INT NULL);
INSERT #dc (D, C, Lt)
SELECT DISTINCT e.S, e.T, ISNULL(CONVERT(NVARCHAR(4000), e.Lt), N'')
FROM #d AS d
JOIN sidata.RaGraphNode AS dn ON dn.RunNo = $r AND dn.K = d.K AND dn.Pk = 1 AND (dn.Fl & 16) = 16
JOIN sidata.RaGraphEdge AS e ON e.RunNo = $r AND e.S = d.K AND e.L = 2
JOIN sidata.RaGraphNode AS c ON c.RunNo = $r AND c.K = e.T AND c.Pk = 1 AND (c.Fl & 3) <> 0;
CREATE TABLE #x (D BINARY(16) NOT NULL, C BINARY(16) NOT NULL, P BINARY(16) NOT NULL, S BINARY(16) NOT NULL, T BINARY(16) NOT NULL);
INSERT #x (D, C, P, S, T)
SELECT DISTINCT dc.D, dc.C, cp.P, re.T, st.T
FROM (SELECT DISTINCT D, C FROM #dc) AS dc
JOIN sidata.RaGraphCP AS cp ON cp.RunNo = $r AND cp.C = dc.C
JOIN sidata.RaGraphEdge AS re ON re.RunNo = $r AND re.S = cp.P AND re.L = 1
JOIN sidata.RaGraphST AS st ON st.RunNo = $r AND st.S = re.T
WHERE st.T <> dc.D;
CREATE CLUSTERED INDEX cx ON #x (D, T);
CREATE TABLE #n (K BINARY(16) NOT NULL PRIMARY KEY, Fl INT NOT NULL, NodeId NVARCHAR(MAX) NULL, NodeName NVARCHAR(MAX) NULL, NodeLabel NVARCHAR(MAX) NULL,
                 Bh BIGINT NULL, Cvss FLOAT NULL, B INT NULL);
INSERT #n (K, Fl, NodeId, NodeName, NodeLabel, Bh, Cvss)
SELECT n.K, n.Fl, n.NodeId, n.NodeName, n.NodeLabel, n.Bh, n.Cvss
FROM (SELECT D AS K FROM #x UNION SELECT C FROM #x UNION SELECT P FROM #x UNION SELECT S FROM #x UNION SELECT T FROM #x) AS k
JOIN sidata.RaGraphNode AS n ON n.RunNo = $r AND n.K = k.K AND n.Pk = 1;
CREATE TABLE #lt (I INT IDENTITY(1,1) NOT NULL PRIMARY KEY, Lt NVARCHAR(4000) $bin NOT NULL, N BIGINT NOT NULL, Ev TINYINT NULL);
INSERT #lt (Lt, N) SELECT DISTINCT dc.Lt, DATALENGTH(dc.Lt) FROM #dc AS dc;
UPDATE dc SET I = lt.I FROM #dc AS dc JOIN #lt AS lt ON lt.Lt = dc.Lt AND lt.N = DATALENGTH(dc.Lt);
CREATE TABLE #lb (I INT IDENTITY(1,1) NOT NULL PRIMARY KEY, Lb NVARCHAR(MAX) $bin NOT NULL, N BIGINT NOT NULL, Kv TINYINT NULL, Ts TINYINT NULL);
INSERT #lb (Lb, N)
SELECT DISTINCT ISNULL(n.NodeLabel, N'') $bin, DATALENGTH(ISNULL(n.NodeLabel, N''))
FROM #n AS n WHERE n.K IN (SELECT C FROM #x UNION SELECT T FROM #x);
UPDATE n SET B = lb.I
FROM #n AS n JOIN #lb AS lb ON lb.Lb = ISNULL(n.NodeLabel, N'') $bin AND lb.N = DATALENGTH(ISNULL(n.NodeLabel, N''))
WHERE n.K IN (SELECT C FROM #x UNION SELECT T FROM #x);
"@
        Classes = @"
SET NOCOUNT ON;
SELECT W = 1, I, V = CONVERT(NVARCHAR(MAX), Lt) FROM #lt
UNION ALL
SELECT W = 2, I, V = Lb FROM #lb;
"@
        Paths = @"
SET NOCOUNT ON;
IF EXISTS (SELECT 1 FROM #lt WHERE Ev IS NULL) OR EXISTS (SELECT 1 FROM #lb WHERE Kv IS NULL OR Ts IS NULL) BEGIN RAISERROR(N'the attack-path slice: a text of the slice was not classified', 16, 1); RETURN; END;
CREATE TABLE #pc (D BINARY(16) NOT NULL, T BINARY(16) NOT NULL, C BINARY(16) NOT NULL, I INT NOT NULL, B INT NULL, Fl INT NOT NULL);
INSERT #pc (D, T, C, I, B, Fl)
SELECT q.D, q.T, q.C, q.I, cn.B, cn.Fl
FROM (SELECT DISTINCT x.D, x.T, x.C, dc.I FROM (SELECT DISTINCT D, T, C FROM #x) AS x JOIN #dc AS dc ON dc.D = x.D AND dc.C = x.C) AS q JOIN #n AS cn ON cn.K = q.C;
-- each set from the slice's numbered texts (each pair of numbers once); a text that comes twice is made one by the reader
WITH dt AS (SELECT DISTINCT D, T FROM #x),
ev AS (SELECT q.D, q.T, A = STRING_AGG($(& $enc $ev), N'')
       FROM (SELECT DISTINCT D, T, I, B FROM #pc) AS q JOIN #lt AS lt ON lt.I = q.I JOIN #lb AS lb ON lb.I = q.B GROUP BY q.D, q.T),
de AS (SELECT q.D, q.T, A = STRING_AGG($(& $enc 'CONVERT(NVARCHAR(MAX), lt.Lt COLLATE DATABASE_DEFAULT)'), N'')
       FROM (SELECT DISTINCT D, T, I FROM #pc) AS q JOIN #lt AS lt ON lt.I = q.I GROUP BY q.D, q.T),
cr AS (SELECT q.D, q.T, A = STRING_AGG($(& $enc 'cn.NodeName'), N'')
       FROM (SELECT DISTINCT D, T, C FROM #pc WHERE (Fl & 1) = 1) AS q JOIN #n AS cn ON cn.K = q.C WHERE DATALENGTH(ISNULL(cn.NodeName, N'')) > 0 GROUP BY q.D, q.T),
fh AS (SELECT q.D, q.T, A = STRING_AGG($(& $enc '(lb.Lb COLLATE DATABASE_DEFAULT)'), N'')
       FROM (SELECT DISTINCT D, T, B FROM #pc) AS q JOIN #lb AS lb ON lb.I = q.B GROUP BY q.D, q.T),
ri AS (SELECT q.D, q.T, A = STRING_AGG($(& $enc "ISNULL(pn.NodeName, N'')"), N'')
       FROM (SELECT DISTINCT D, T, P FROM #x) AS q LEFT JOIN #n AS pn ON pn.K = q.P GROUP BY q.D, q.T),
sp AS (SELECT dt.D, dt.T, Ev = ev.A, De = de.A, Cr = cr.A, Fh = fh.A, Ri = ri.A FROM dt
       LEFT JOIN ev ON ev.D = dt.D AND ev.T = dt.T LEFT JOIN de ON de.D = dt.D AND de.T = dt.T LEFT JOIN cr ON cr.D = dt.D AND cr.T = dt.T
       LEFT JOIN fh ON fh.D = dt.D AND fh.T = dt.T LEFT JOIN ri ON ri.D = dt.D AND ri.T = dt.T),
ot AS (SELECT q.D, q.T, Other = $other FROM (SELECT DISTINCT D, T, P FROM #x) AS q LEFT JOIN #n AS pn ON pn.K = q.P GROUP BY q.D, q.T),
sc AS (SELECT z.D, z.T, z.S FROM (
        SELECT q.D, q.T, q.S, rn = ROW_NUMBER() OVER (PARTITION BY q.D, q.T ORDER BY ISNULL(n.NodeName, N'') COLLATE Latin1_General_100_BIN2, ISNULL(n.NodeLabel, N'') COLLATE Latin1_General_100_BIN2, q.S)
        FROM (SELECT DISTINCT D, T, S FROM #x) AS q LEFT JOIN sidata.RaGraphNode AS n ON n.RunNo = $r AND n.K = q.S AND n.Pk = 1) AS z WHERE z.rn = 1)
SELECT R = CONCAT($(& $pk "CONVERT(VARCHAR(32), dt.D, 2)"), $(& $pk "ISNULL(dn.NodeId, N'')"), $(& $pk "ISNULL(dn.NodeName, N'')"),
                  $(& $pk "ISNULL(tn.NodeId, N'')"), $(& $pk "ISNULL(tn.NodeName, N'')"), $(& $pk "ISNULL(tn.NodeLabel, N'')"), $(& $pk "tb.Ts"),
                  $(& $pk "ISNULL(sp.Ev, N'')"), $(& $pk "ISNULL(sp.De, N'')"), $(& $pk "ISNULL(sp.Cr, N'')"), $(& $pk "ISNULL(sp.Fh, N'')"), $(& $pk "ISNULL(sp.Ri, N'')"),
                  $(& $pk "ISNULL(sn.NodeName, N'')"), $(& $pk "ISNULL(sn.NodeLabel, N'')"), $(& $pk "ot.Other")),
       Cvss = dn.Cvss
FROM dt
JOIN sp ON sp.D = dt.D AND sp.T = dt.T
JOIN ot ON ot.D = dt.D AND ot.T = dt.T
JOIN sc ON sc.D = dt.D AND sc.T = dt.T
LEFT JOIN #n AS dn ON dn.K = dt.D
LEFT JOIN #n AS tn ON tn.K = dt.T
LEFT JOIN #lb AS tb ON tb.I = tn.B
LEFT JOIN #n AS sn ON sn.K = sc.S
ORDER BY dt.D, dt.T;
DROP TABLE #pc;
"@
        PathsSummary = @"
SET NOCOUNT ON;
IF EXISTS (SELECT 1 FROM #lt WHERE Ev IS NULL) OR EXISTS (SELECT 1 FROM #lb WHERE Kv IS NULL OR Ts IS NULL) BEGIN RAISERROR(N'the attack-path slice: a text of the slice was not classified', 16, 1); RETURN; END;
WITH pr AS (SELECT DISTINCT x.D, x.T, cn.B, dc.I
            FROM (SELECT DISTINCT D, T, C FROM #x) AS x JOIN #dc AS dc ON dc.D = x.D AND dc.C = x.C JOIN #n AS cn ON cn.K = x.C)
SELECT D = CONVERT(VARCHAR(32), pr.D, 2),
       DId = ISNULL(dn.NodeId, N''), DName = ISNULL(dn.NodeName, N''), Cvss = dn.Cvss,
       TId = ISNULL(tn.NodeId, N''), TName = ISNULL(tn.NodeName, N''), TLabel = ISNULL(tn.NodeLabel, N''), Ts = tb.Ts,
       Fh = CONVERT(NVARCHAR(MAX), lb.Lb), De = CONVERT(NVARCHAR(MAX), lt.Lt)
FROM pr
JOIN #lb AS lb ON lb.I = pr.B
JOIN #lt AS lt ON lt.I = pr.I
LEFT JOIN #n AS dn ON dn.K = pr.D
LEFT JOIN #n AS tn ON tn.K = pr.T
LEFT JOIN #lb AS tb ON tb.I = tn.B
ORDER BY pr.D, pr.T, pr.B, pr.I;
"@
        Enrich = @"
SET NOCOUNT ON;
SELECT K = CONVERT(VARCHAR(32), n.K, 2), n.Seq, n.DeviceKey, n.RiskFactorSet
FROM (SELECT DISTINCT D FROM #x) AS d
JOIN sidata.RaGraphNode AS n ON n.RunNo = $r AND n.K = d.D AND n.Bh IS NOT NULL AND n.Bh % $n = $i
ORDER BY n.K, n.Seq;
"@
        Done = "DROP TABLE #x; DROP TABLE #dc; DROP TABLE #d; DROP TABLE #n; DROP TABLE #lt; DROP TABLE #lb;"
    }
}

# ------------------------------------------------------------------------------------------------------------------
#  S1 / S2 INTO SQL, ONCE PER RUN
# ------------------------------------------------------------------------------------------------------------------
function Get-RAGpsAnswerRows {
    <# The rows of a hunting answer, each a dictionary (the answer's own bag; odata annotations left out). #>
    param($Resp)
    if ($null -eq $Resp) { return , @() }
    if ($Resp -is [System.Collections.IEnumerable] -and -not ($Resp -is [string]) -and -not ($Resp -is [System.Collections.IDictionary])) { return , @($Resp) }
    if ($Resp.PSObject.Properties['_SIDirectRows']) { return , @($Resp._SIDirectRows) }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Resp.Results)) {
        if ($null -eq $r) { continue }
        if ($r.PSObject.Properties['AdditionalProperties'] -and $null -ne $r.AdditionalProperties) { $out.Add($r.AdditionalProperties) } else { $out.Add($r) }
    }
    return , $out.ToArray()
}

function Get-RAGpsCountValue {
    <# PURE. The Count of a count answer; $null when there is none. #>
    param([AllowEmptyCollection()][object[]]$Rows)
    if (@($Rows).Count -eq 0) { return 0L }
    foreach ($n in 'Count', 'count_') { $v = Get-RAGpsValue -Row $Rows[0] -Name $n; if ($null -ne $v) { return [long]$v } }
    return $null
}

function ConvertTo-RAGpsJsonText {
    <# PURE. A JSON string literal (null -> null). System.Text.Json where it is (PowerShell 7), else ConvertTo-Json. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ($script:RAGpsStj) { return ('"' + [System.Text.Json.JsonEncodedText]::Encode([string]$Text).Value + '"') }
    return (ConvertTo-Json -InputObject ([string]$Text) -Compress)
}
$script:RAGpsStj = $null -ne ('System.Text.Json.JsonEncodedText' -as [type])
$script:RAGpsHexRx = [regex]'^[0-9A-Fa-f]{32}$'

function ConvertTo-RAGpsNodeItem {
    <# PURE. One S1 row -> the JSON object text sidata.RaGraphNode is written from (built as text: millions of rows). A key
       that is not 32 hex digits is refused (the load then fails: never a node stored under a wrong key). #>
    param([Parameter(Mandatory)]$Row)
    $k = [string](Get-RAGpsValue -Row $Row -Name 'K')
    if (-not $script:RAGpsHexRx.IsMatch($k)) { throw ('a node of the attack-path graph came without its key ({0})' -f $k) }
    $fl = [int](Get-RAGpsValue -Row $Row -Name 'Fl')
    $cv = ConvertTo-RAGpsDouble (Get-RAGpsValue -Row $Row -Name 'Cvss')
    $sb = New-Object System.Text.StringBuilder 256
    [void]$sb.Append('{"K":"').Append($k).Append('","Fl":').Append($fl.ToString([System.Globalization.CultureInfo]::InvariantCulture))
    [void]$sb.Append(',"NodeId":').Append((ConvertTo-RAGpsJsonText ([string](Get-RAGpsValue -Row $Row -Name 'NodeId'))))
    [void]$sb.Append(',"NodeName":').Append((ConvertTo-RAGpsJsonText ([string](Get-RAGpsValue -Row $Row -Name 'NodeName'))))
    [void]$sb.Append(',"NodeLabel":').Append((ConvertTo-RAGpsJsonText ([string](Get-RAGpsValue -Row $Row -Name 'NodeLabel'))))
    [void]$sb.Append(',"Cvss":'); if ($null -eq $cv) { [void]$sb.Append('null') } else { [void]$sb.Append(([double]$cv).ToString('R', [System.Globalization.CultureInfo]::InvariantCulture)) }
    if (($fl -band 16) -eq 16) {
        $bh = Get-RAGpsValue -Row $Row -Name 'Bh'
        [void]$sb.Append(',"DeviceKey":').Append((ConvertTo-RAGpsJsonText ([string](Get-RAGpsValue -Row $Row -Name 'DeviceKey'))))
        [void]$sb.Append(',"Bh":'); if ($null -eq $bh -or [string]$bh -eq '' -or $bh -is [System.Collections.IDictionary]) { [void]$sb.Append('null') } else { [void]$sb.Append(([long]$bh).ToString([System.Globalization.CultureInfo]::InvariantCulture)) }
        $rf = ConvertTo-RAGpsArray (Get-RAGpsValue -Row $Row -Name 'RiskFactorSet')
        [void]$sb.Append(',"Rf":')
        if ($null -eq $rf) { [void]$sb.Append('null') } else { [void]$sb.Append('[').Append((@($rf | ForEach-Object { ConvertTo-RAGpsJsonText ([string]$_) }) -join ',')).Append(']') }
    } else { [void]$sb.Append(',"DeviceKey":null,"Bh":null,"Rf":null') }
    return $sb.Append('}').ToString()
}

function ConvertTo-RAGpsEdgeItem {
    <# PURE. One S2 row -> the JSON object text sidata.RaGraphEdge is written from (built as text: millions of rows). Keys
       that are not 32 hex digits are refused (the load then fails). #>
    param([Parameter(Mandatory)]$Row)
    if ($Row -is [System.Collections.IDictionary]) { $s = [string]$Row['S']; $t = [string]$Row['T']; $l = $Row['L']; $lt = $Row['Lt'] }
    else { $s = [string](Get-RAGpsValue -Row $Row -Name 'S'); $t = [string](Get-RAGpsValue -Row $Row -Name 'T'); $l = Get-RAGpsValue -Row $Row -Name 'L'; $lt = Get-RAGpsValue -Row $Row -Name 'Lt' }
    if (-not $script:RAGpsHexRx.IsMatch($s) -or -not $script:RAGpsHexRx.IsMatch($t)) { throw ('an edge of the attack-path graph came without its keys ({0} -> {1})' -f $s, $t) }
    $ltText = 'null'; if ($null -ne $lt -and [string]$lt -ne '') { $ltText = ConvertTo-RAGpsJsonText ([string]$lt) }
    return ('{"S":"' + $s + '","T":"' + $t + '","L":' + ([int]$l).ToString([System.Globalization.CultureInfo]::InvariantCulture) + ',"Lt":' + $ltText + '}')
}

function Read-RAGpsStep {
    <#
        One read (S1 or S2) in parts, every part written as it comes: -Expected rows (the source's count) in parts of about
        -TargetRows. A part advanced hunting answers 504 twice, or one too large / too slow for it, is split in two (the same
        hash at twice the count: the halves are exactly the part), and its halves are read next. Parts finer than the rows
        there are do not help: a part still refused there fails the read; a throttled / busy part is asked again after the others
        (the hunting call itself waits on 429s); a query defect or a part that cannot be read after every round fails the
        read. Returns @{ Rows; Calls; Parts; Finest; Seconds }. -Hunt { param($Kql) rows }; -Write { param($Rows) written }.
    #>
    param([Parameter(Mandatory)][ValidateSet('Nodes', 'Edges')][string]$Step, [Parameter(Mandatory)][scriptblock]$Hunt, [Parameter(Mandatory)][scriptblock]$Write,
          [long]$Expected = 0, [double]$TargetRows = 30000, [int]$Rounds = 4, [scriptblock]$Log, [scriptblock]$Pause)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $start = [long][Math]::Max(1, [Math]::Ceiling([double]$Expected / [Math]::Max(1.0, $TargetRows)))
    # the count of parts past which a smaller part can not hold fewer rows (a small graph: still two halvings, for a passing fault)
    $useful = [long][Math]::Max([long]$Expected, $start * 4)
    $queue = New-Object System.Collections.Generic.LinkedList[object]
    for ($p = 0L; $p -lt $start; $p++) { [void]$queue.AddLast(@{ Mod = $start; Idx = $p; Seen = 0; Tries = 0 }) }
    $late = New-Object System.Collections.Generic.List[object]
    $rows = 0L; $calls = 0; $finest = $start; $parts = 0
    $kqlOf = { param($part) if ($Step -eq 'Nodes') { Get-RAGpsNodeKql -Pages $part.Mod -Page $part.Idx } else { Get-RAGpsEdgeKql -Pages $part.Mod -Page $part.Idx } }
    $round = 0
    while ($true) {
        while ($queue.Count -gt 0) {
            $part = $queue.First.Value; $queue.RemoveFirst()
            $canSplit = (($part.Mod * 2) -le [long][int]::MaxValue)
            $script:RAGatewayTimeoutStopAt = Get-RAGatewayTimeoutStopAt -Seen $part.Seen -SplitAt 2 -Off:(-not $canSplit)
            $script:_LastGraphHuntingGatewayTimeouts = 0
            $calls++
            try {
                $got = & $Hunt (& $kqlOf $part)
                $script:RAGatewayTimeoutStopAt = 0
                $rows += [long](& $Write @($got))
                $parts++
            } catch {
                $script:RAGatewayTimeoutStopAt = 0
                $err = $_
                $act = Get-RABucketFailureAction -Err $err -AllTimedOut ([bool]$script:_LastGraphHuntingAllTimedOut)
                if ($act -eq 'Retry') {
                    # the hunting call's own count of its 504 answers; a call that reported none counts its own 504 once
                    $gw = [int]$script:_LastGraphHuntingGatewayTimeouts
                    if ($gw -le 0 -and (Test-RABucketGatewayTimeout -Err $err)) { $gw = 1 }
                    $part.Seen = [int]$part.Seen + [int][Math]::Max(0, $gw)
                    if ((Get-RAGatewayTimeoutAction -Err $err -Count $part.Seen -SplitAt 2 -CanSplit $canSplit) -eq 'Split') { $act = 'Split' }
                }
                if ($act -eq 'Split' -and $canSplit -and [long]$part.Mod -lt $useful) {
                    # the halves go first: when every size is refused, the end is reached after a few questions, not after all parts of all sizes
                    $m2 = [long]$part.Mod * 2
                    [void]$queue.AddFirst(@{ Mod = $m2; Idx = [long]$part.Idx + [long]$part.Mod; Seen = 0; Tries = 0 })
                    [void]$queue.AddFirst(@{ Mod = $m2; Idx = [long]$part.Idx; Seen = 0; Tries = 0 })
                    if ($m2 -gt $finest) { $finest = $m2 }
                    if ($Log) { & $Log 'INFO' ('the attack-path graph read ({0}): part {1}/{2} was too heavy for advanced hunting -- read as two halves' -f $Step, ($part.Idx + 1), $part.Mod) }
                    continue
                }
                if ($act -eq 'Retry') { $part.Tries = [int]$part.Tries + 1; $late.Add($part); continue }
                throw ('the attack-path graph could not be read ({0}, part {1}/{2}): {3}' -f $Step, ($part.Idx + 1), $part.Mod, $err.Exception.Message)
            }
        }
        if ($late.Count -eq 0) { break }
        $round++
        if ($round -gt $Rounds) { throw ('the attack-path graph could not be read ({0}): {1} part(s) were still refused after {2} rounds -- {3}' -f $Step, $late.Count, $Rounds, 'advanced hunting was busy or throttled') }
        if ($Pause) { & $Pause $round } elseif (Get-Command -Name Get-RABucketRetryDelaySeconds -ErrorAction SilentlyContinue) { Start-Sleep -Seconds ([int](Get-RABucketRetryDelaySeconds -Attempt $round)) } else { Start-Sleep -Seconds (30 * $round) }
        foreach ($x in $late) { [void]$queue.AddLast($x) }
        $late.Clear()
    }
    $sw.Stop()
    return @{ Rows = $rows; Calls = $calls; Parts = $parts; Finest = $finest; Seconds = $sw.Elapsed.TotalSeconds }
}

function Invoke-RAGpsLoad {
    <#
        The run's graph into SQL: the earlier leftovers swept, both reads counted, read in parts and written, the stored
        rows checked against both counts, both counts asked again (a graph that changed while it was read is read once
        more, never mixed), then the one row per node id and the two walks. Returns @{ RunKey; RunNo; Nodes; Edges; Cp; St;
        Calls; Parts; Seconds }. Any shortfall throws (the caller makes it "lookup unavailable": the reports are not complete).
    #>
    param([Parameter(Mandatory)]$Stream, [Parameter(Mandatory)][scriptblock]$Hunt, [double]$TargetRows = 30000, [scriptblock]$Log, [scriptblock]$Pause)
    $sql = Get-RAGpsSql
    $run = { param($s, $p, $mode) Invoke-RAStreamSql -Stream $Stream -Sql $s -Params $p -Mode $mode -What 'storing the attack-path graph of this run' }
    if ([int](& $run $sql.Exists @{} 'scalar') -ne 1) { throw 'the database does not have the tables for the attack-path graph yet (the updater adds them with the data schema)' }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $grain = [string]$Stream.Grain; if (-not $grain) { $grain = ([string]$Stream.RunKey -split '\|')[0] }
    $swept = [int](& $run $sql.Sweep @{ RunKey = [string]$Stream.RunKey; Grain = $grain } 'scalar')
    if ($swept -gt 0 -and $Log) { & $Log 'INFO' ('the attack-path graph: {0} graph(s) an earlier run left in the database were removed' -f $swept) }
    $count = { param($kql) $ans = & $Hunt $kql; $c = Get-RAGpsCountValue -Rows (Get-RAGpsRows $ans); if ($null -eq $c) { throw 'the count of the attack-path graph read returned no Count column' }; [long]$c }
    $calls = 0; $parts = 0
    $runNo = 0
    try {
    for ($attempt = 1; ; $attempt++) {
        $runNo = [int](& $run $sql.Begin @{ RunKey = [string]$Stream.RunKey; Grain = $grain } 'scalar')
        $nN = & $count (Get-RAGpsNodeKql -Count); $nE = & $count (Get-RAGpsEdgeKql -Count); $calls += 2
        $wstate = @{ Chunk = [long]0; RunNo = $runNo; Invoke = $Stream.Invoke; Sql = $sql }
        $writeOf = {
            param($what, $rowsIn)
            $items = New-Object System.Collections.Generic.List[string]
            foreach ($x in (Get-RAGpsRows $rowsIn)) { if ($null -eq $x) { continue }; if ($what -eq 'Nodes') { $items.Add((ConvertTo-RAGpsNodeItem -Row $x)) } else { $items.Add((ConvertTo-RAGpsEdgeItem -Row $x)) } }
            if ($items.Count -eq 0) { return 0L }
            $cref = [ref]([long]$wstate.Chunk)
            $stmt = $wstate.Sql.Edges; if ($what -eq 'Nodes') { $stmt = $wstate.Sql.Nodes }
            $w = [long](Write-SIDataJsonRows -Invoke $wstate.Invoke -Sql $stmt -Items $items.ToArray() -Params @{ RunNo = [string]$wstate.RunNo } -ChunkChars $cref -What 'the attack-path graph')
            $wstate.Chunk = [long]$cref.Value
            if ($w -ne $items.Count) { throw ('the attack-path graph: {0} row(s) read, {1} stored' -f $items.Count, $w) }
            $w
        }
        $rn = Read-RAGpsStep -Step Nodes -Hunt $Hunt -Write { param($r) & $writeOf 'Nodes' $r } -Expected $nN -TargetRows $TargetRows -Log $Log -Pause $Pause
        $re = Read-RAGpsStep -Step Edges -Hunt $Hunt -Write { param($r) & $writeOf 'Edges' $r } -Expected $nE -TargetRows $TargetRows -Log $Log -Pause $Pause
        $calls += $rn.Calls + $re.Calls; $parts += $rn.Parts + $re.Parts
        $sN = [long](& $run $sql.CountNodes @{ RunNo = [string]$runNo } 'scalar'); $sE = [long](& $run $sql.CountEdges @{ RunNo = [string]$runNo } 'scalar')
        $aN = & $count (Get-RAGpsNodeKql -Count); $aE = & $count (Get-RAGpsEdgeKql -Count); $calls += 2
        $ok = ($sN -eq $nN -and $sE -eq $nE -and $aN -eq $nN -and $aE -eq $nE -and $rn.Rows -eq $nN -and $re.Rows -eq $nE)
        if ($ok) { break }
        $null = & $run $sql.Drop @{ RunNo = [string]$runNo } 'scalar'
        $why = ('the source counted {0:N0} node(s) and {1:N0} edge(s) before the read and {2:N0} / {3:N0} after it; {4:N0} / {5:N0} were stored' -f $nN, $nE, $aN, $aE, $sN, $sE)
        if ($attempt -ge 2) { throw ('the attack-path graph could not be read whole -- ' + $why) }
        if ($Log) { & $Log 'INFO' ('the attack-path graph changed while it was read ({0}) -- it is read again' -f $why) }
    }
    $null = & $run $sql.Pick @{ RunNo = [string]$runNo } 'scalar'
    $wkAns = & $run $sql.Walk @{ RunNo = [string]$runNo } 'reader'
    $wk = Get-RAGpsRows $wkAns
    $cp = 0L; $st = 0L
    if ($wk.Count -gt 0) { $cp = [long](Get-RAGpsValue -Row $wk[0] -Name 'Cp'); $st = [long](Get-RAGpsValue -Row $wk[0] -Name 'St') }
    $null = & $run $sql.Ready @{ RunNo = [string]$runNo; Nodes = [string]$nN; Edges = [string]$nE } 'scalar'
    } catch {
        # nothing of a graph that was not read whole is left for a report to read (the next load sweeps it too)
        if ($runNo -gt 0) { try { $null = & $run $sql.Drop @{ RunNo = [string]$runNo } 'scalar' } catch { } }
        throw
    }
    $sw.Stop()
    return @{ RunKey = [string]$Stream.RunKey; RunNo = $runNo; Nodes = $nN; Edges = $nE; Cp = $cp; St = $st; Calls = $calls; Parts = $parts; Seconds = $sw.Elapsed.TotalSeconds }
}

function Sync-RAGraphStage {
    <# The run's graph in SQL, ONCE per run (a queue worker uses its producer's load and never loads itself). A failure is
       remembered for the run and thrown as "lookup unavailable": every report that needs the graph is NOT COMPLETE and
       keeps its last complete result -- never a smaller graph. -Hunt { param($Kql) rows } is a test seam. #>
    param([Parameter(Mandatory)]$Stream, [scriptblock]$Hunt, [double]$TargetRows = 0, [scriptblock]$Pause)
    if ($null -ne $script:RAGpsSet -and [string]$script:RAGpsSet.RunKey -eq [string]$Stream.RunKey) { return $script:RAGpsSet }
    if ($script:RAGpsSetFailed) { throw (New-RALookupUnavailableError -Message ([string]$script:RAGpsSetFailed)) }
    if ($script:RAGpsWorker) { throw (New-RALookupUnavailableError -Message 'a lookup this report needs could not be read -- the attack-path graph of this run was not loaded by its producer') }
    if (-not $Hunt) {
        $Hunt = {
            param($Kql)
            $mr = 4; if ([int]$global:GraphQueryMaxRetries -gt 0) { $mr = [int]$global:GraphQueryMaxRetries }
            $age = 45; if ([int]$global:GraphReconnectMaxAgeMinutes -gt 0) { $age = [int]$global:GraphReconnectMaxAgeMinutes }
            $resp = Invoke-GraphHuntingQuery -Query $Kql -ReconnectMaxAgeMinutes $age -MaxRetries $mr
            Get-RAGpsAnswerRows -Resp $resp
        }
    }
    if ($TargetRows -le 0) { $TargetRows = 30000; if (Get-Command -Name Get-SIRaPlanningRowLimit -ErrorAction SilentlyContinue) { $TargetRows = [double](Get-SIRaPlanningRowLimit -Backend 'hunting') } }
    $log = { param($l, $m) if ($l -eq 'WARN' -and (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue)) { Write-Warn2 $m } elseif (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) { Write-Info $m } }
    try {
        $set = Invoke-RAGpsLoad -Stream $Stream -Hunt $Hunt -TargetRows $TargetRows -Log $log -Pause $Pause
    } catch {
        $why = 'a lookup this report needs could not be read -- ' + [string]$_.Exception.Message
        $script:RAGpsSetFailed = $why
        & $log 'WARN' ('the attack-path graph could not be read for this run -- the attack-path reports from vulnerable devices to Azure are not complete this run and keep their last complete result: {0}' -f $_.Exception.Message)
        throw (New-RALookupUnavailableError -Message $why)
    }
    $script:RAGpsSet = $set
    & $log 'INFO' ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, "the attack-path graph is in the database for this run: {0:N0} node(s) and {1:N0} edge(s), read in {2} part(s) ({3} request(s)) in {4:F1}s -- the attack-path reports from vulnerable devices to Azure are joined there, slice by slice", $set.Nodes, $set.Edges, $set.Parts, $set.Calls, $set.Seconds))
    return $set
}

function Complete-RAGraphStageRun {
    <# The run's end (the producer / the single job): the note on paths whose principal is a device read in another slice,
       and the run's graph removed from SQL (what a run that stopped leaves is removed by the next load). Never throws. #>
    Write-RAGraphStageNote
    if ($null -ne $script:RAGpsSet -and $script:RAStreamOn -and $null -ne $script:RAStream -and -not $script:RAGpsWorker) {
        try { $null = Invoke-RAStreamSql -Stream $script:RAStream -Sql (Get-RAGpsSql).Drop -Params @{ RunNo = [string]$script:RAGpsSet.RunNo } -Mode 'scalar' }
        catch { if (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue) { Write-Warn2 ('the attack-path graph of this run could not be removed from the database (the next run removes it): {0}' -f $_.Exception.Message) } }
    }
    $script:RAGpsSet = $null
    $script:RAGpsCiCache = @{}
}

function Write-RAGraphStageNote {
    <# Once per run (per process): how many attack paths now name a principal that is a vulnerable device -- the query read
       such a device as a node without a name when it was in another slice. Said only when there are any. Also the note on
       slices made without the compiled helper (Write-RAGpsFastNote). #>
    try { Write-RAGpsFastNote } catch { }
    if ($null -eq $script:RAGpsRun -or $script:RAGpsRun.Said) { return }
    $n = 0L; foreach ($v in $script:RAGpsRun.OtherPart.Values) { $n += [long]$v }
    $script:RAGpsRun.Said = $true
    if ($n -gt 0 -and (Get-Command -Name Write-Info -ErrorAction SilentlyContinue)) {
        Write-Info ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, "the attack-path report now names {0:N0} identit(ies) that are themselves vulnerable devices: earlier runs listed those paths with that name left empty when the device was read in another part of the report", $n))
    }
}

# ------------------------------------------------------------------------------------------------------------------
#  ONE SLICE: SQL -> the query's path rows -> the rest of the query
# ------------------------------------------------------------------------------------------------------------------
function Get-RAGpsClassApplySql {
    <#
        PURE. The query's case rules over the slice's distinct texts (-Rows of the Classes read: W 1 a device edge text, 2 a
        node label; I its number; V the text), evaluated by the same .NET comparisons as before, written back as whole
        numbers only (a session batch carries no parameters, and no text has to be written into SQL): #lt.Ev (the device
        edge's class, Get-RAGpsDeviceEdgeClass), #lb.Kv (the known secret kind, Get-RAGpsKnownSecretIndex) and #lb.Ts (the
        storage-account label, Test-RAGpsStorageLabel). One statement per 1,000 values (a VALUES list's limit).
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $lt = New-Object System.Collections.Generic.List[string]; $lb = New-Object System.Collections.Generic.List[string]
    $inv = [System.Globalization.CultureInfo]::InvariantCulture
    foreach ($x in @($Rows)) {
        if ($null -eq $x) { continue }
        $w = [int](Get-RAGpsValue -Row $x -Name 'W'); $i = [long](Get-RAGpsValue -Row $x -Name 'I')
        $v = Get-RAGpsValue -Row $x -Name 'V'; $t = $(if ($null -eq $v) { '' } else { [string]$v })
        if ($w -eq 1) { $lt.Add(('({0},{1})' -f $i.ToString($inv), (Get-RAGpsDeviceEdgeClass -DeviceEdge $t))) }
        else { $lb.Add(('({0},{1},{2})' -f $i.ToString($inv), (Get-RAGpsKnownSecretIndex -Label $t), $(if (Test-RAGpsStorageLabel -Label $t) { 1 } else { 0 }))) }
    }
    $out = New-Object System.Collections.Generic.List[string]
    for ($a = 0; $a -lt $lt.Count; $a += 1000) {
        $part = $lt.GetRange($a, [Math]::Min(1000, $lt.Count - $a)) -join ','
        $out.Add("SET NOCOUNT ON; UPDATE lt SET Ev = v.Ev FROM #lt AS lt JOIN (VALUES $part) AS v (I, Ev) ON v.I = lt.I;")
    }
    for ($a = 0; $a -lt $lb.Count; $a += 1000) {
        $part = $lb.GetRange($a, [Math]::Min(1000, $lb.Count - $a)) -join ','
        $out.Add("SET NOCOUNT ON; UPDATE lb SET Kv = v.Kv, Ts = v.Ts FROM #lb AS lb JOIN (VALUES $part) AS v (I, Kv, Ts) ON v.I = lb.I;")
    }
    return , $out.ToArray()
}

function Get-RAGpsSliceData {
    <# One slice's finished path rows and device rows from SQL, on one connection (the data seam's 'session' mode): the
       build, the case rules over the slice's distinct texts, the paths of -Grain, the device rows. Returns
       @{ Grain; Paths; Enrich (key -> rows) }. #>
    param([Parameter(Mandatory)]$Stream, [Parameter(Mandatory)][int]$RunNo, [long]$Count = 1, [long]$Index = 0, [ValidateSet('Detailed', 'Summary')][string]$Grain = 'Detailed')
    $q = Get-RAGpsSliceSql -RunNo $RunNo -Count $Count -Index $Index
    $inv = $Stream.Invoke
    if (-not ($inv.PSObject.Properties['SISqlSession'] -and [bool]$inv.SISqlSession)) { throw 'the database connection cannot hold one session for a slice (it is needed for the attack-path graph)' }
    $box = @{ P = @(); E = @() }
    $pathsSql = $q.Paths; if ($Grain -eq 'Summary') { $pathsSql = $q.PathsSummary }
    $step = {
        param($Run)
        $null = & $Run $q.Build 'nonquery'
        $a0 = & $Run $q.Classes 'reader'
        foreach ($s in (Get-RAGpsClassApplySql -Rows (Get-RAGpsRows $a0))) { $null = & $Run $s 'nonquery' }
        $a1 = & $Run $pathsSql 'reader'; $box.P = Get-RAGpsRows $a1
        $a2 = & $Run $q.Enrich 'reader'; $box.E = Get-RAGpsRows $a2
        $null = & $Run $q.Done 'nonquery'
        $true
    }   # not a closure: run from inside the seam, it still sees this function's $box / $q and the engine's functions
    $null = & $inv '' @{} 'session' $step
    $paths = @($box.P | Where-Object { $null -ne $_ })
    $enrich = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($x in @($box.E)) {
        if ($null -eq $x) { continue }
        $k = [string](Get-RAGpsValue -Row $x -Name 'K')
        if (-not $enrich.ContainsKey($k)) { $enrich[$k] = New-Object System.Collections.Generic.List[object] }
        $enrich[$k].Add($x)
    }
    return @{ Grain = $Grain; Paths = $paths; Enrich = $enrich }
}

function ConvertFrom-RAGpsSetText {
    <# PURE. One set as the slice statement sends it ("<UTF-16 length>:<text>" after one another) -> its values once each
       (ordinal), in ordinal order: KQL make_set as Get-RAGpsSortedSet keeps it. -Take n keeps the first n (make_set(x, n)
       after the sort, as before). A text that is not that form throws (never a set read short). #>
    param([AllowNull()][AllowEmptyString()][string]$Text, [int]$Take = 0)
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    if ($null -ne $Text) {
        $t = [string]$Text; $p = 0; $len = $t.Length
        while ($p -lt $len) {
            $c = $t.IndexOf([char]':', $p)
            if ($c -le $p) { throw 'the attack-path slice: a set came back in a form it was not sent in' }
            $n = [int]::Parse($t.Substring($p, $c - $p), [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture)
            if ($c + 1 + $n -gt $len) { throw 'the attack-path slice: a set came back shorter than it was sent' }
            [void]$set.Add($t.Substring($c + 1, $n))
            $p = $c + 1 + $n
        }
    }
    $arr = New-Object 'string[]' $set.Count
    $set.CopyTo($arr)
    [System.Array]::Sort($arr, [System.StringComparer]::Ordinal)
    if ($Take -gt 0) {
        # the credential list as before: an object[] (@(... | Where-Object)), cut after the sort
        $n = [Math]::Min($Take, $arr.Length)
        $o = New-Object 'object[]' $n
        for ($i = 0; $i -lt $n; $i++) { $o[$i] = $arr[$i] }
        return , $o
    }
    return , ([object[]]$arr)   # a string[] seen as object[], as Get-RAGpsSortedSet gives it
}

function ConvertTo-RAGpsPathRows {
    <#
        PURE. The query's _Paths rows of one slice from its SQL rows, which carry them finished (Get-RAGpsSliceSql Paths /
        PathsSummary): Detailed one row per device and target (the entry vectors, device edges, credentials (at most 10, as
        make_set(..., 10)), first-hop labels, reached identities, a role scope, the device's CVSS); Summary one row per
        device, target, first-hop label and device edge (the query keeps every match row; its summarize reads only sets /
        max / min / dcount, so the distinct rows give the same result). Here only each set's ordinal order is made and the
        columns named. Each row carries _K (the device key) for the device-row join. Also returns OtherPart: the Detailed
        rows whose principal is a vulnerable device outside this slice (counted in SQL).
    #>
    param([Parameter(Mandatory)][hashtable]$Data, [Parameter(Mandatory)][ValidateSet('Detailed', 'Summary')][string]$Grain, [long]$Count = 1, [long]$Index = 0)
    if ($Data.ContainsKey('Grain') -and [string]$Data.Grain -ne $Grain) { throw ('the attack-path slice was read for the {0} report, not for {1}' -f $Data.Grain, $Grain) }
    $out = New-Object System.Collections.Generic.List[object]
    $other = 0L
    $types = @{}
    # #1275 (rest): the compiled helper makes the Detailed rows when it is there (the same rows; $null = it could not)
    if ($Grain -eq 'Detailed') {
        $fx = Get-RAGpsFastType
        if ($null -ne $fx) {
            $cmp = $fx::ComparerOf(([ordered]@{}))
            $st = Get-RAGpsTargetType -TargetLabel 'microsoft.storage/storageaccounts'; $az = Get-RAGpsTargetType -TargetLabel ''
            $oth = [long[]]::new(1)
            $fr = $null
            try { $fr = $fx::DetailedPathRows([object[]]@($Data.Paths), $cmp, [string]$st.Type, [string]$st.Name, [string]$az.Type, [string]$az.Name, $oth) }
            catch { $fr = $null; Write-RAGpsFastThrow -What 'the path rows' -Err $_ }
            if ($null -ne $fr) { $script:RAGpsFastUsed['PathRows']++; return @{ Rows = $fr; OtherPart = [long]$oth[0] } }
            Add-RAGpsFastFallback -Part 'PathRowsPs' -Why ([string]$fx::Why)
        } else { Add-RAGpsFastFallback -Part 'PathRowsPs' -Why (Get-RAGpsFastNotThere) }
    }
    $cols = @('R', 'D', 'DId', 'DName', 'Cvss', 'TId', 'TName', 'TLabel', 'Ts', 'Ev', 'De', 'Cr', 'Fh', 'Ri', 'SName', 'SLabel', 'Other')
    foreach ($row in @($Data.Paths)) {
        # the row's values as Get-RAGpsValue reads them (a SQL row is a dictionary of plain values: read straight)
        $h = $row
        $plain = $row -is [hashtable]
        if ($plain) { foreach ($v in $row.Values) { if ($v -is [System.DBNull] -or $v -is [System.Collections.IDictionary] -or $v -is [System.Management.Automation.PSCustomObject]) { $plain = $false; break } } }
        if (-not $plain) { $h = @{}; foreach ($c in $cols) { $h[$c] = Get-RAGpsValue -Row $row -Name $c } }
        if ($Grain -eq 'Detailed') {
            # the finished row as ONE packed text (Get-RAGpsSliceSql Paths)
            $f = ConvertFrom-RAGpsPackedRow -Text ([string]$h['R']) -Fields 15
            $h = @{ D = $f[0]; DId = $f[1]; DName = $f[2]; TId = $f[3]; TName = $f[4]; TLabel = $f[5]; Ts = $f[6]; Ev = $f[7]; De = $f[8]; Cr = $f[9]; Fh = $f[10]; Ri = $f[11]
                     SName = $f[12]; SLabel = $f[13]; Other = $f[14]; Cvss = $h['Cvss'] }
        }
        $tLabel = [string]$h['TLabel']
        $ts = [int]$h['Ts']
        if (-not $types.ContainsKey($ts)) { $types[$ts] = $(if ($ts -eq 1) { Get-RAGpsTargetType -TargetLabel 'microsoft.storage/storageaccounts' } else { Get-RAGpsTargetType -TargetLabel '' }) }
        $tt = $types[$ts]
        $cv = $h['Cvss']; if ($null -ne $cv -and -not ($cv -is [double])) { $cv = ConvertTo-RAGpsDouble $cv }
        $dk = [string]$h['D']
        if ($Grain -eq 'Summary') {
            $out.Add([ordered]@{ _K = $dk; EntryPointDeviceId = [string]$h['DId']; EntryPointDevice = [string]$h['DName']; MaxCvssScore = $cv
                                 FirstHopLabel = [string]$h['Fh']; DeviceEdge = [string]$h['De']
                                 TargetAzureAssetId = [string]$h['TId']; TargetAzureAsset = [string]$h['TName']; TargetLabel = $tLabel
                                 TargetType = $tt.Type; AttackPathName = $tt.Name })
            continue
        }
        if ([int]$h['Other'] -eq 1) { $other++ }
        $out.Add([ordered]@{
            _K = $dk
            EntryPointDeviceId = [string]$h['DId']; EntryPointDevice = [string]$h['DName']
            TargetAzureAssetId = [string]$h['TId']; TargetAzureAsset = [string]$h['TName']; TargetLabel = $tLabel
            EntryVectors      = (ConvertFrom-RAGpsSetText -Text $h['Ev'])
            DeviceEdges       = (ConvertFrom-RAGpsSetText -Text $h['De'])
            CredentialNodes   = (ConvertFrom-RAGpsSetText -Text $h['Cr'] -Take 10)
            FirstHopLabels    = (ConvertFrom-RAGpsSetText -Text $h['Fh'])
            ReachedIdentities = (ConvertFrom-RAGpsSetText -Text $h['Ri'])
            ViaRoleScope      = [string]$h['SName']
            ViaRoleScopeType  = [string]$h['SLabel']
            MaxCvssScore      = $cv
            TargetType        = $tt.Type
            AttackPathName    = $tt.Name
        })
    }
    return @{ Rows = $out.ToArray(); OtherPart = $other }
}

function New-RAGpsCiIndex {
    <# PURE. A lookup's rows indexed by its key column (ordinal, as a KQL join compares), with its column names. #>
    param([AllowEmptyCollection()][object[]]$Rows, [Parameter(Mandatory)][string]$Key, [string[]]$Columns)
    $ix = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
    $cols = @($Columns | Where-Object { -not [string]::IsNullOrEmpty([string]$_) })
    foreach ($r in @($Rows)) {
        if ($null -eq $r) { continue }
        if ($cols.Count -eq 0) { $cols = @(if ($r -is [System.Collections.IDictionary]) { $r.Keys } else { $r.PSObject.Properties.Name }) }
        $k = Get-RAGpsValue -Row $r -Name $Key
        if (Test-RAGpsEmpty $k) { continue }
        if (-not $ix.ContainsKey([string]$k)) { $ix[[string]$k] = New-Object System.Collections.Generic.List[object] }
        $ix[[string]$k].Add($r)
    }
    return @{ Index = $ix; Columns = $cols }
}

function Get-RAGpsCiIndexOnce {
    <# #1275 (rest): the query's lookup -Name indexed by -Key ONCE per process, not again in every slice: read through the
       engine's lookup cache as each slice reads it (Get-RAGpsLetRows), and the index made before is used only while that
       cache hands back the very same rows (the same object, the same columns) -- any other answer is indexed again. #>
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Key)
    $lr = Get-RAGpsLetRows -Query $Query -Name $Name
    if ($null -eq $script:RAGpsCiCache) { $script:RAGpsCiCache = @{} }
    $ck = $Name + '|' + $Key
    $cols = (@($lr.Columns) -join [char]31)
    $hit = $script:RAGpsCiCache[$ck]
    if ($null -ne $hit -and $null -ne $lr.Source -and [object]::ReferenceEquals($hit.Source, $lr.Source) -and [string]::Equals($hit.Cols, $cols, [System.StringComparison]::Ordinal)) { return $hit.Index }
    $ix = New-RAGpsCiIndex -Rows $lr.Rows -Key $Key -Columns $lr.Columns
    if ($null -ne $lr.Source) { $script:RAGpsCiCache[$ck] = @{ Source = $lr.Source; Cols = $cols; Index = $ix } }
    return $ix
}

function ConvertTo-RAGpsDetailedRows {
    <#
        PURE. The Detailed query after its _Paths, row for row: the device row (_DeviceEnrichment), the device's CI
        (_ciLink, kept when coalesce(si_in_scope_, true)), the target's CI (_ciPeer), the columns, the weights, the excluded
        configuration ids, the project and the sort. -Enrich: device key -> its slice rows (DeviceKey, RiskFactorSet).
        #1275 (rest): ONE pass -- each (path, device row, CI) row is built once and the columns that do not depend on the
        target's CI are worked out once for it; a target CI row adds only its own columns. The weights read the row's
        columns exactly as before (Get-RAGpsWeight -Over: the columns this row sets, over the path's and the CI's), through a
        plan made once (Get-RAGpsWeightPlan).
    #>
    param([AllowEmptyCollection()][object[]]$Paths = @(), $Enrich, [Parameter(Mandatory)][hashtable]$Link, [Parameter(Mandatory)][hashtable]$Peer, $Weights, [string[]]$FinalIds = @())
    $out = New-Object System.Collections.Generic.List[object]
    $excluded = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($x in @($FinalIds)) { [void]$excluded.Add([string]$x) }
    $plan = Get-RAGpsWeightPlan -Config $Weights
    $weighted = -not ($null -eq $Weights -or @($Weights.Fields).Count -eq 0)
    $noWeight = @{ Factor = [long]100; Detailed = '' }
    $linkCols = @($Link.Columns)
    # ---- the fast way (#1275 rest): what depends only on a device row, a CI row or a target CI row is worked out ONCE for
    # it (a device has many paths) -- exactly the values the row-by-row way below gives, so it is taken only when every
    # column of a row can be read from where it comes from: no CI column has a name the path row, the device row's
    # columns (NodeId, DeviceKey, RiskFactorSet) or TargetKey also have (the names compared as the row's own dictionary
    # compares them), and no two CI columns differ only by case. A path that does not meet it goes the row-by-row way.
    $linkDict = [ordered]@{}; $fastAll = $true
    foreach ($c in $linkCols) { if ($linkDict.Contains([string]$c)) { $fastAll = $false }; $linkDict[[string]$c] = $true }
    foreach ($n in 'NodeId', 'DeviceKey', 'RiskFactorSet', 'TargetKey', 'TargetType', 'AttackPathName', 'TargetAzureAssetId', 'TargetAzureAsset', 'EntryPointDevice', 'EntryPointDeviceId', 'MaxCvssScore') { if ($linkDict.Contains($n)) { $fastAll = $false } }
    $colOf = @{}   # a column the query reads from the CI -> the CI column that holds it ($null = the row has no such column)
    foreach ($n in 'si_asset_name', 'si_ci_id', 'si_class', 'si_rf_p', 'si_rf_names_') {
        $colOf[$n] = $null
        foreach ($c in $linkCols) { $one = [ordered]@{}; $one[[string]$c] = $true; if ($one.Contains($n)) { $colOf[$n] = [string]$c } }
    }
    # the columns the row has set when the query computes its weights (in the order it sets them); a weight field is read
    # there first, then from the CI, the device row, the path row
    $overNames = @('Target_Tier', 'Target_cmdbId', 'Target_cmdbName', 'Target_cmdbCriticality', 'Target_cmdbDataSensitivity', 'cmdbId', 'cmdbName', 'cmdbCriticality', 'cmdbDataSensitivity',
                   'CriticalityTier', 'CriticalityTierLevel', 'SecurityDomain', 'Category', 'Subcategory', 'ConfigurationName', 'ConfigurationId', 'AssetName', 'AssetId', 'AssetType', 'Impact',
                   'SecuritySeverity', 'RiskFactor_Consequence', 'RF_P_RiskFactorsCount', 'RF_P_CiFactors', 'RF_P_CiFactorNames', 'RiskFactorIds', 'RiskFactor_Probability', 'RiskFactor_Probability_Detailed')
    $wFields = New-Object System.Collections.Generic.List[object]
    if ($weighted) {
        foreach ($f in $plan.Fields) {
            $fn = [string]$f.Field; $kind = 'none'; $canon = $null
            foreach ($o in $overNames) { $one = [ordered]@{}; $one[$o] = $true; if ($one.Contains($fn)) { $kind = 'over'; $canon = $o } }
            if ($kind -eq 'none') {
                $lc = $null; foreach ($c in $linkCols) { $one = [ordered]@{}; $one[[string]$c] = $true; if ($one.Contains($fn)) { $lc = [string]$c } }
                if ($null -ne $lc) { $kind = 'link'; $canon = $lc }
                else { foreach ($o in 'NodeId', 'DeviceKey', 'RiskFactorSet', 'TargetKey') { $one = [ordered]@{}; $one[$o] = $true; if ($one.Contains($fn)) { $kind = 'base'; $canon = $o } } }
                if ($kind -eq 'none' -and $fn -ne '') { $kind = 'path' }
            }
            $wFields.Add(@{ Field = $fn; Kind = $kind; Canon = $canon })
        }
    }
    $refCmp = [System.Collections.Generic.ReferenceEqualityComparer]::Instance
    $eMemo = New-Object 'System.Collections.Generic.Dictionary[object,object]' ($refCmp)
    $lMemo = New-Object 'System.Collections.Generic.Dictionary[object,object]' ($refCmp)
    $peMemo = New-Object 'System.Collections.Generic.Dictionary[object,object]' ($refCmp)
    $pdMemo = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([System.StringComparer]::Ordinal)
    $nullE = New-Object object; $nullL = New-Object object; $nullPe = New-Object object
    $memoNo = 0
    $loopPaths = @($Paths)
    # ---- the compiled way (#1275 rest): the same loop in .NET over the same worked-out device / CI / target CI values;
    # $null from it = a value it does not answer exactly -> the PowerShell loop below makes every row
    $fx = $null
    if ($fastAll -and $loopPaths.Count -gt 0 -and -not ($weighted -and (Test-RAGpsAnyKindNone -Fields $wFields))) {
        $fx = Get-RAGpsFastType
        if ($null -eq $fx) { Add-RAGpsFastFallback -Part 'DetailedPs' -Why (Get-RAGpsFastNotThere) }
    }
    elseif ($fastAll -and $loopPaths.Count -gt 0) { Add-RAGpsFastFallback -Part 'DetailedPs' -Why 'a weight field names no column' }
    if ($null -ne $fx) {
        $fr = $null
        try { $fr = Invoke-RAGpsFastDetailed -Fx $fx -Paths $loopPaths -Enrich $Enrich -Link $Link -Peer $Peer -LinkCols $linkCols -ColOf $colOf -Excluded $excluded -Weighted $weighted -Plan $plan -WFields $wFields }
        catch { $fr = $null; Write-RAGpsFastThrow -What 'the report rows' -Err $_ }
        if ($null -ne $fr) { $out.AddRange([object[]]$fr); $loopPaths = @(); $script:RAGpsFastUsed['Detailed']++ }
        else { Add-RAGpsFastFallback -Part 'DetailedPs' -Why ([string]$fx::Why) }
    }
    foreach ($p in $loopPaths) {
        $enr = @($null); $l0 = $null
        if ($null -ne $Enrich -and $Enrich.TryGetValue([string]$p._K, [ref]$l0) -and $l0.Count -gt 0) { $enr = @($l0.ToArray()) }
        $fastP = $fastAll
        if ($fastP) {
            foreach ($c in $linkCols) { if ($p.Contains([string]$c)) { $fastP = $false; break } }
            if ($fastP) { foreach ($n in 'si_asset_name', 'si_ci_id', 'si_class', 'si_rf_p', 'si_rf_names_', 'NodeId', 'DeviceKey', 'RiskFactorSet', 'TargetKey') { if ($p.Contains($n)) { $fastP = $false; break } } }
        }
        if ($fastP) {
            $sub = $p.TargetType; $cfgName = $p.AttackPathName
            $tgt = [string]$p.TargetAzureAssetId; if ($p.TargetType -eq 'Storage account') { $tgt = [string]$p.TargetAzureAsset }
            $cfgId = [string]$p.EntryPointDevice + '->' + $tgt
            $impact = $p.MaxCvssScore; $severity = Get-RAGpsSeverity $p.MaxCvssScore
            $targetKey = ([string]$p.TargetAzureAssetId).ToLowerInvariant()
            $peers = @($null); $l2 = $null
            if ($targetKey -ne '' -and $Peer.Index.TryGetValue($targetKey, [ref]$l2)) { $peers = @($l2.ToArray()) }
            $excludedP = $excluded.Contains([string]$cfgId)
            foreach ($e in $enr) {
                $ek = $(if ($null -eq $e) { $nullE } else { $e })
                $em = $null
                if (-not $eMemo.TryGetValue($ek, [ref]$em)) {
                    $memoNo++
                    if ($null -ne $e) { $dk = [string](Get-RAGpsValue -Row $e -Name 'DeviceKey'); $rfs = ConvertTo-RAGpsArray (Get-RAGpsValue -Row $e -Name 'RiskFactorSet') } else { $dk = $null; $rfs = $null }
                    $lk = @($null); $l1 = $null
                    if (-not (Test-RAGpsEmpty $dk) -and $Link.Index.TryGetValue([string]$dk, [ref]$l1)) { $lk = @($l1.ToArray()) }
                    $rfStr = New-Object System.Collections.Generic.List[string]
                    foreach ($v in @($rfs)) { if ($null -ne $v) { $rfStr.Add((ConvertTo-RAGpsKqlString $v)) } }
                    $em = @{ No = $memoNo; Dk = $dk; DkEmpty = (Test-RAGpsEmpty $dk); Rfs = $rfs; RfCount = $(if ($null -ne $rfs) { [long]@($rfs).Count } else { $null }); Links = $lk; RfStr = $rfStr.ToArray() }
                    $eMemo[$ek] = $em
                }
                $nodeId = $(if ($null -ne $e) { $p.EntryPointDeviceId } else { $null })
                foreach ($l in $em.Links) {
                    $lkk = $(if ($null -eq $l) { $nullL } else { $l })
                    $lm = $null
                    if (-not $lMemo.TryGetValue($lkk, [ref]$lm)) {
                        $memoNo++
                        $vals = @{}; foreach ($c in $linkCols) { $vals[[string]$c] = Get-RAGpsValue -Row $l -Name ([string]$c) }
                        $get = { param($n) if ($null -eq $colOf[$n]) { $null } else { $vals[$colOf[$n]] } }
                        $inScope = ConvertTo-RAGpsBool (Get-RAGpsValue -Row $l -Name 'si_in_scope_')
                        $ci = & $get 'si_ci_id'
                        $cf = ConvertTo-RAGpsArray (& $get 'si_rf_p'); if ($null -eq $cf) { $cf = @() }
                        $cn = ConvertTo-RAGpsArray (& $get 'si_rf_names_'); if ($null -eq $cn) { $cn = @() }
                        $ids = New-Object System.Collections.Generic.List[string]
                        foreach ($v in @($cf)) { $ids.Add((ConvertTo-RAGpsKqlString $v)) }
                        $cnStr = New-Object System.Collections.Generic.List[string]
                        foreach ($v in @($cn)) { if ($null -ne $v) { $cnStr.Add((ConvertTo-RAGpsKqlString $v)) } }
                        $lm = @{ No = $memoNo; Out = ($null -ne $inScope -and -not $inScope); An = (ConvertTo-RAGpsKqlString (& $get 'si_asset_name')); Ci = $ci; CiEmpty = (Test-RAGpsEmpty $ci)
                                 AssetType = $(if ((ConvertTo-RAGpsKqlString (& $get 'si_class')) -ne '') { 'Endpoint' } else { 'Device' }); Cf = $cf; Cn = $cn; CfCount = @($cf).Count
                                 RfIds = ($ids -join ';'); CnStr = $cnStr.ToArray(); Vals = $vals }
                        $lMemo[$lkk] = $lm
                    }
                    if ($lm.Out) { continue }
                    $assetName = $(if ($lm.An -ne '') { $lm.An } else { [string]$p.EntryPointDevice })
                    if (-not $lm.CiEmpty) { $assetId = [string]$lm.Ci }
                    elseif (-not $em.DkEmpty) { $assetId = [string]$em.Dk }
                    else { $assetId = ([string]$p.EntryPointDeviceId).ToLowerInvariant() }
                    $cnt = 0L; if ($null -ne $em.RfCount) { $cnt = [long]$em.RfCount }
                    $prob = [long]($cnt + $lm.CfCount)
                    $pk = [string]$em.No + '|' + [string]$lm.No
                    $probDet = $null
                    if (-not $pdMemo.TryGetValue($pk, [ref]$probDet)) {
                        $arr = New-Object 'string[]' ($em.RfStr.Length + $lm.CnStr.Length)
                        [System.Array]::Copy($em.RfStr, 0, $arr, 0, $em.RfStr.Length); [System.Array]::Copy($lm.CnStr, 0, $arr, $em.RfStr.Length, $lm.CnStr.Length)
                        [System.Array]::Sort($arr, [System.StringComparer]::Ordinal)
                        $probDet = ($arr -join ';'); $pdMemo[$pk] = $probDet
                    }
                    foreach ($pe in $peers) {
                        $pkk = $(if ($null -eq $pe) { $nullPe } else { $pe })
                        $pm = $null
                        if (-not $peMemo.TryGetValue($pkk, [ref]$pm)) {
                            $tTier = Get-RAGpsValue -Row $pe -Name 'peer_tier'; $tId = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_id'; $tName = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_name'
                            $tCrit = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_criticality'; $tSens = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_data_sensitivity'
                            $tier = ConvertTo-RAGpsInt $tTier
                            $pm = @{ TTier = $tTier; TId = $tId; TName = $tName; TCrit = $tCrit; TSens = $tSens; CmdbId = (ConvertTo-RAGpsKqlString $tId); CmdbName = (ConvertTo-RAGpsKqlString $tName)
                                     CmdbCrit = (ConvertTo-RAGpsKqlString $tCrit); CmdbSens = (ConvertTo-RAGpsKqlString $tSens); Tier = $tier; Level = (Get-RAGpsTierLevel $tier) }
                            $peMemo[$pkk] = $pm
                        }
                        $wt = $noWeight
                        if ($weighted) {
                            $wr = [ordered]@{}
                            foreach ($wf in $wFields) {
                                switch ($wf.Kind) {
                                    'over' {
                                        # (the two lists are set as they are: a switch would hand an array on element by element)
                                        if ($wf.Canon -eq 'RF_P_CiFactors') { $wr[$wf.Field] = [object[]]@($lm.Cf); break }
                                        if ($wf.Canon -eq 'RF_P_CiFactorNames') { $wr[$wf.Field] = [object[]]@($lm.Cn); break }
                                        # each value set as it is (an arm's output would hand an array on element by element: [] would read as '', ["x"] as 'x')
                                        switch ($wf.Canon) {
                                            'Target_Tier' { $wr[$wf.Field] = $pm.TTier }
                                            'Target_cmdbId' { $wr[$wf.Field] = $pm.TId }
                                            'Target_cmdbName' { $wr[$wf.Field] = $pm.TName }
                                            'Target_cmdbCriticality' { $wr[$wf.Field] = $pm.TCrit }
                                            'Target_cmdbDataSensitivity' { $wr[$wf.Field] = $pm.TSens }
                                            'cmdbId' { $wr[$wf.Field] = $pm.CmdbId }
                                            'cmdbName' { $wr[$wf.Field] = $pm.CmdbName }
                                            'cmdbCriticality' { $wr[$wf.Field] = $pm.CmdbCrit }
                                            'cmdbDataSensitivity' { $wr[$wf.Field] = $pm.CmdbSens }
                                            'CriticalityTier' { $wr[$wf.Field] = $pm.Tier }
                                            'CriticalityTierLevel' { $wr[$wf.Field] = $pm.Level }
                                            'SecurityDomain' { $wr[$wf.Field] = 'Endpoint' }
                                            'Category' { $wr[$wf.Field] = 'AttackPath_VulnerableDeviceToAzure' }
                                            'Subcategory' { $wr[$wf.Field] = $sub }
                                            'ConfigurationName' { $wr[$wf.Field] = $cfgName }
                                            'ConfigurationId' { $wr[$wf.Field] = $cfgId }
                                            'AssetName' { $wr[$wf.Field] = $assetName }
                                            'AssetId' { $wr[$wf.Field] = $assetId }
                                            'AssetType' { $wr[$wf.Field] = $lm.AssetType }
                                            'Impact' { $wr[$wf.Field] = $impact }
                                            'SecuritySeverity' { $wr[$wf.Field] = $severity }
                                            'RiskFactor_Consequence' { $wr[$wf.Field] = [long]0 }
                                            'RF_P_RiskFactorsCount' { $wr[$wf.Field] = $em.RfCount }
                                            'RiskFactorIds' { $wr[$wf.Field] = $lm.RfIds }
                                            'RiskFactor_Probability' { $wr[$wf.Field] = $prob }
                                            'RiskFactor_Probability_Detailed' { $wr[$wf.Field] = $probDet }
                                        }
                                    }
                                    'link' { $wr[$wf.Field] = $lm.Vals[$wf.Canon] }
                                    'base' {
                                        if ($wf.Canon -eq 'NodeId') { $wr[$wf.Field] = $nodeId }
                                        elseif ($wf.Canon -eq 'DeviceKey') { $wr[$wf.Field] = $em.Dk }
                                        elseif ($wf.Canon -eq 'RiskFactorSet') { $wr[$wf.Field] = $em.Rfs }
                                        else { $wr[$wf.Field] = $targetKey }
                                    }
                                    'path' { if ($wf.Field -ne '_K' -and $p.Contains($wf.Field)) { $wr[$wf.Field] = $p[$wf.Field] } }
                                }
                            }
                            $wt = Get-RAGpsWeight -Row $wr -Plan $plan
                        }
                        if ($excludedP) { continue }
                        $o = [ordered]@{
                            SecurityDomain = 'Endpoint'; Category = 'AttackPath_VulnerableDeviceToAzure'; Subcategory = $sub; ConfigurationName = $cfgName; ConfigurationId = $cfgId
                            AssetName = $assetName; AssetId = $assetId; AssetType = $lm.AssetType; Impact = $impact; SecuritySeverity = $severity
                            CriticalityTier = $pm.Tier; CriticalityTierLevel = $pm.Level; RiskFactor_Consequence = [long]0; RiskFactor_Probability = $prob
                            RiskFactor_Probability_Detailed = $probDet; RiskFactorIds = $lm.RfIds
                            RiskScore_Weight_Detailed = [string]$wt.Detailed; RiskScore_Weight_Factor = [long]$wt.Factor; RiskFactor_Weight = [long]$wt.Factor
                            cmdbId = $pm.CmdbId; cmdbName = $pm.CmdbName; cmdbCriticality = $pm.CmdbCrit; cmdbDataSensitivity = $pm.CmdbSens
                            EntryPointDevice = $p['EntryPointDevice']; EntryVectors = $p['EntryVectors']; ReachedIdentities = $p['ReachedIdentities']; TargetAzureAsset = $p['TargetAzureAsset']
                            ViaRoleScope = $p['ViaRoleScope']; ViaRoleScopeType = $p['ViaRoleScopeType']; MaxCvssScore = $p['MaxCvssScore']; CredentialNodes = $p['CredentialNodes']
                        }
                        $out.Add([pscustomobject]$o)
                    }
                }
            }
            continue
        }
        # ---- row by row (a path whose columns a CI column would overwrite)
        foreach ($e in $enr) {
            $base = [ordered]@{}
            foreach ($k in $p.Keys) { if ($k -ne '_K') { $base[$k] = $p[$k] } }
            if ($null -ne $e) { $base.NodeId = $p.EntryPointDeviceId; $base.DeviceKey = [string](Get-RAGpsValue -Row $e -Name 'DeviceKey'); $base.RiskFactorSet = (ConvertTo-RAGpsArray (Get-RAGpsValue -Row $e -Name 'RiskFactorSet')) }
            else { $base.NodeId = $null; $base.DeviceKey = $null; $base.RiskFactorSet = $null }
            $links = @($null); $l1 = $null
            if (-not (Test-RAGpsEmpty $base.DeviceKey) -and $Link.Index.TryGetValue([string]$base.DeviceKey, [ref]$l1)) { $links = @($l1.ToArray()) }
            foreach ($l in $links) {
                # the (path, device row, CI) row: its own copy only when the device has more than one CI row
                $r = $base
                if ($links.Count -gt 1) { $r = [ordered]@{}; foreach ($k in $base.Keys) { $r[$k] = $base[$k] } }
                foreach ($c in $linkCols) { $r[$c] = Get-RAGpsValue -Row $l -Name $c }
                $inScope = ConvertTo-RAGpsBool (Get-RAGpsValue -Row $l -Name 'si_in_scope_')
                if ($null -ne $inScope -and -not $inScope) { continue }
                $r.TargetKey = ([string]$r.TargetAzureAssetId).ToLowerInvariant()
                # what does not depend on the target's CI (read from this row, as the query reads it)
                $sub = $r.TargetType
                $cfgName = $r.AttackPathName
                $tgt = [string]$r.TargetAzureAssetId; if ($r.TargetType -eq 'Storage account') { $tgt = [string]$r.TargetAzureAsset }
                $cfgId = [string]$r.EntryPointDevice + '->' + $tgt
                $an = ConvertTo-RAGpsKqlString $r.si_asset_name
                $assetName = $(if ($an -ne '') { $an } else { [string]$r.EntryPointDevice })
                $ci = Get-RAGpsValue -Row $r -Name 'si_ci_id'
                if (-not (Test-RAGpsEmpty $ci)) { $assetId = [string]$ci }
                elseif (-not (Test-RAGpsEmpty $r.DeviceKey)) { $assetId = [string]$r.DeviceKey }
                else { $assetId = ([string]$r.EntryPointDeviceId).ToLowerInvariant() }
                $assetType = $(if ((ConvertTo-RAGpsKqlString $r.si_class) -ne '') { 'Endpoint' } else { 'Device' })
                $impact = $r.MaxCvssScore
                $severity = Get-RAGpsSeverity $r.MaxCvssScore
                $rfs = $r.RiskFactorSet
                $rfCount = $(if ($null -ne $rfs) { [long]@($rfs).Count } else { $null })
                $cf = ConvertTo-RAGpsArray $r.si_rf_p; if ($null -eq $cf) { $cf = @() }
                $cn = ConvertTo-RAGpsArray $r.si_rf_names_; if ($null -eq $cn) { $cn = @() }
                $ids = New-Object System.Collections.Generic.List[string]
                foreach ($v in @($cf)) { $ids.Add((ConvertTo-RAGpsKqlString $v)) }
                $rfIds = ($ids -join ';')
                $cnt = 0L; if ($null -ne $rfCount) { $cnt = [long]$rfCount }
                $prob = [long]($cnt + @($cf).Count)
                $all = New-Object System.Collections.Generic.List[string]
                foreach ($v in @($rfs)) { if ($null -ne $v) { $all.Add((ConvertTo-RAGpsKqlString $v)) } }
                foreach ($v in @($cn)) { if ($null -ne $v) { $all.Add((ConvertTo-RAGpsKqlString $v)) } }
                $arr = $all.ToArray(); [System.Array]::Sort($arr, [System.StringComparer]::Ordinal)
                $probDet = ($arr -join ';')
                $peers = @($null); $l2 = $null
                if ($r.TargetKey -ne '' -and $Peer.Index.TryGetValue([string]$r.TargetKey, [ref]$l2)) { $peers = @($l2.ToArray()) }
                foreach ($pe in $peers) {
                    $tTier = Get-RAGpsValue -Row $pe -Name 'peer_tier'
                    $tId = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_id'
                    $tName = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_name'
                    $tCrit = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_criticality'
                    $tSens = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_data_sensitivity'
                    $cmdbId = ConvertTo-RAGpsKqlString $tId
                    $cmdbName = ConvertTo-RAGpsKqlString $tName
                    $cmdbCrit = ConvertTo-RAGpsKqlString $tCrit
                    $cmdbSens = ConvertTo-RAGpsKqlString $tSens
                    $tier = ConvertTo-RAGpsInt $tTier
                    $tierLevel = Get-RAGpsTierLevel $tier
                    $wt = $noWeight
                    if ($weighted) {
                        # the columns this row has set when the query computes its weights (over the path's and the CI's)
                        $set = [ordered]@{
                            Target_Tier = $tTier; Target_cmdbId = $tId; Target_cmdbName = $tName; Target_cmdbCriticality = $tCrit; Target_cmdbDataSensitivity = $tSens
                            cmdbId = $cmdbId; cmdbName = $cmdbName; cmdbCriticality = $cmdbCrit; cmdbDataSensitivity = $cmdbSens; CriticalityTier = $tier; CriticalityTierLevel = $tierLevel
                            SecurityDomain = 'Endpoint'; Category = 'AttackPath_VulnerableDeviceToAzure'; Subcategory = $sub; ConfigurationName = $cfgName; ConfigurationId = $cfgId
                            AssetName = $assetName; AssetId = $assetId; AssetType = $assetType; Impact = $impact; SecuritySeverity = $severity; RiskFactor_Consequence = [long]0
                            RF_P_RiskFactorsCount = $rfCount; RF_P_CiFactors = [object[]]@($cf); RF_P_CiFactorNames = [object[]]@($cn); RiskFactorIds = $rfIds
                            RiskFactor_Probability = $prob; RiskFactor_Probability_Detailed = $probDet
                        }
                        $wt = Get-RAGpsWeight -Row $r -Plan $plan -Over $set
                    }
                    if ($excluded.Contains([string]$cfgId)) { continue }
                    $o = [ordered]@{
                        SecurityDomain = 'Endpoint'; Category = 'AttackPath_VulnerableDeviceToAzure'; Subcategory = $sub; ConfigurationName = $cfgName; ConfigurationId = $cfgId
                        AssetName = $assetName; AssetId = $assetId; AssetType = $assetType; Impact = $impact; SecuritySeverity = $severity
                        CriticalityTier = $tier; CriticalityTierLevel = $tierLevel; RiskFactor_Consequence = [long]0; RiskFactor_Probability = $prob
                        RiskFactor_Probability_Detailed = $probDet; RiskFactorIds = $rfIds
                        RiskScore_Weight_Detailed = [string]$wt.Detailed; RiskScore_Weight_Factor = [long]$wt.Factor; RiskFactor_Weight = [long]$wt.Factor
                        cmdbId = $cmdbId; cmdbName = $cmdbName; cmdbCriticality = $cmdbCrit; cmdbDataSensitivity = $cmdbSens
                        EntryPointDevice = $r['EntryPointDevice']; EntryVectors = $r['EntryVectors']; ReachedIdentities = $r['ReachedIdentities']; TargetAzureAsset = $r['TargetAzureAsset']
                        ViaRoleScope = $r['ViaRoleScope']; ViaRoleScopeType = $r['ViaRoleScopeType']; MaxCvssScore = $r['MaxCvssScore']; CredentialNodes = $r['CredentialNodes']
                    }
                    $out.Add([pscustomobject]$o)
                }
            }
        }
    }
    # sort by EntryPointDevice asc, TargetAzureAsset asc (ordinal, stable)
    $arr = $out.ToArray()
    $keys = New-Object 'string[]' $arr.Length
    for ($i = 0; $i -lt $arr.Length; $i++) { $keys[$i] = ('{0}{1}{2}{3}{4:D10}' -f $arr[$i].EntryPointDevice, [char]0, $arr[$i].TargetAzureAsset, [char]0, $i) }
    [System.Array]::Sort($keys, $arr, [System.StringComparer]::Ordinal)
    return , $arr
}

function ConvertTo-RAGpsSummaryRows {
    <#
        PURE. The Summary query after its _Paths, for one slice: the device row, the device's CI (_ciLink, kept when
        coalesce(si_in_scope_, true)), the per-path columns, the summarize by (domain, category, subcategory, name, id, tier,
        tier level, CMDB id / name / criticality / data sensitivity), the columns after it, the weights, the excluded
        configuration ids, the project and the sort. The engine merges the slices' groups afterwards, as it always has.
    #>
    param([AllowEmptyCollection()][object[]]$Paths = @(), $Enrich, [Parameter(Mandatory)][hashtable]$Link, $Weights, [string[]]$FinalIds = @())
    $groups = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
    $order = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($Paths)) {
        $enr = @($null); $l0 = $null
        if ($null -ne $Enrich -and $Enrich.TryGetValue([string]$p._K, [ref]$l0) -and $l0.Count -gt 0) { $enr = @($l0.ToArray()) }
        foreach ($e in $enr) {
            $dkey = $null; $rfs = $null
            if ($null -ne $e) { $dkey = [string](Get-RAGpsValue -Row $e -Name 'DeviceKey'); $rfs = ConvertTo-RAGpsArray (Get-RAGpsValue -Row $e -Name 'RiskFactorSet') }
            $links = @($null); $l1 = $null
            if (-not (Test-RAGpsEmpty $dkey) -and $Link.Index.TryGetValue([string]$dkey, [ref]$l1)) { $links = @($l1.ToArray()) }
            foreach ($l in $links) {
                $inScope = ConvertTo-RAGpsBool (Get-RAGpsValue -Row $l -Name 'si_in_scope_')
                if ($null -ne $inScope -and -not $inScope) { continue }
                $cf = ConvertTo-RAGpsArray (Get-RAGpsValue -Row $l -Name 'si_rf_p'); if ($null -eq $cf) { $cf = @() }
                $cn = ConvertTo-RAGpsArray (Get-RAGpsValue -Row $l -Name 'si_rf_names_'); if ($null -eq $cn) { $cn = @() }
                $rfIds = (@($cf | ForEach-Object { ConvertTo-RAGpsKqlString $_ }) -join ';')
                $cnt = 0L; if ($null -ne $rfs) { $cnt = [long]@($rfs).Count }
                $srcProb = [long]($cnt + @($cf).Count)
                $all = New-Object System.Collections.Generic.List[string]
                foreach ($v in @($rfs)) { if ($null -ne $v) { $all.Add((ConvertTo-RAGpsKqlString $v)) } }
                foreach ($v in @($cn)) { if ($null -ne $v) { $all.Add((ConvertTo-RAGpsKqlString $v)) } }
                $arr = $all.ToArray(); [System.Array]::Sort($arr, [System.StringComparer]::Ordinal)
                $srcDet = ($arr -join ';')
                $ci = Get-RAGpsValue -Row $l -Name 'si_ci_id'
                $srcAsset = $(if (-not (Test-RAGpsEmpty $ci)) { [string]$ci } elseif (-not (Test-RAGpsEmpty $dkey)) { $dkey } else { ([string]$p.EntryPointDeviceId).ToLowerInvariant() })
                $tier = ConvertTo-RAGpsInt (Get-RAGpsValue -Row $l -Name 'si_tier')
                $key = [ordered]@{
                    SecurityDomain = 'Endpoint'; Category = 'AttackPath_VulnerableDeviceToAzure'; Subcategory = [string]$p.TargetType
                    ConfigurationName = [string]$p.AttackPathName; ConfigurationId = [string]$p.AttackPathName
                    CriticalityTier = $tier; CriticalityTierLevel = (Get-RAGpsTierLevel $tier)
                    cmdbId = (ConvertTo-RAGpsKqlString (Get-RAGpsValue -Row $l -Name 'si_cmdb_id')); cmdbName = (ConvertTo-RAGpsKqlString (Get-RAGpsValue -Row $l -Name 'si_cmdb_name'))
                    cmdbCriticality = (ConvertTo-RAGpsKqlString (Get-RAGpsValue -Row $l -Name 'si_cmdb_criticality')); cmdbDataSensitivity = (ConvertTo-RAGpsKqlString (Get-RAGpsValue -Row $l -Name 'si_cmdb_data_sensitivity'))
                }
                $gk = (@($key.Values | ForEach-Object { if ($null -eq $_) { [char]1 } else { [string]$_ } }) -join [char]31)
                $g = $null
                if (-not $groups.TryGetValue($gk, [ref]$g)) {
                    $g = @{ Key = $key; Impact = $null; Targets = (New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal))
                            Assets = (New-Object System.Collections.Generic.List[object]); Pairs = (New-Object System.Collections.Generic.List[object]); Issues = (New-Object System.Collections.Generic.List[object])
                            AssetId = $null; Labels = (New-Object System.Collections.Generic.List[object]); Edges = (New-Object System.Collections.Generic.List[object])
                            MaxProb = $null; RfIds = (New-Object System.Collections.Generic.List[object]); Dets = (New-Object System.Collections.Generic.List[object]) }
                    $groups[$gk] = $g; $order.Add($gk)
                }
                if ($null -ne $p.MaxCvssScore -and ($null -eq $g.Impact -or [double]$p.MaxCvssScore -gt [double]$g.Impact)) { $g.Impact = [double]$p.MaxCvssScore }
                [void]$g.Targets.Add([string]$p.TargetAzureAssetId)
                $g.Assets.Add([string]$p.EntryPointDevice); $g.Pairs.Add(([string]$p.EntryPointDevice + '|' + $srcAsset)); $g.Issues.Add([string]$p.TargetAzureAsset)
                if ($null -eq $g.AssetId -or [string]::CompareOrdinal($srcAsset, [string]$g.AssetId) -lt 0) { $g.AssetId = $srcAsset }
                $g.Labels.Add([string]$p.FirstHopLabel); $g.Edges.Add([string]$p.DeviceEdge)
                if ($null -eq $g.MaxProb -or [int]$srcProb -gt [int]$g.MaxProb) { $g.MaxProb = [int]$srcProb }
                if ($rfIds -ne '') { $g.RfIds.Add($rfIds) }
                $g.Dets.Add($srcDet)
            }
        }
    }
    $excluded = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($x in @($FinalIds)) { [void]$excluded.Add([string]$x) }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($gk in $order) {
        $g = $groups[$gk]
        $w = [ordered]@{}; foreach ($k in $g.Key.Keys) { $w[$k] = $g.Key[$k] }
        $w.Impact = $g.Impact
        $w.UniqueIssues = [long]$g.Targets.Count
        $w.ImpactedAssetsList = Get-RAGpsSortedSet -Values $g.Assets.ToArray()
        $w.ImpactedAssetPairs = Get-RAGpsSortedSet -Values $g.Pairs.ToArray()
        $w.IssueList = Get-RAGpsSortedSet -Values $g.Issues.ToArray()
        $w.AssetId = $g.AssetId
        $w.EntryVectorTypes = Get-RAGpsSortedSet -Values $g.Labels.ToArray()
        $w.DeviceEdgeTypes = Get-RAGpsSortedSet -Values $g.Edges.ToArray()
        $w.Max_Source_RiskFactor_Probability = $g.MaxProb
        $rfSet = Get-RAGpsSortedSet -Values $g.RfIds.ToArray()
        $w.RiskFactorIds = ($rfSet -join ';')
        $w.All_Source_RiskFactor_Probability_Detailed = Get-RAGpsSortedSet -Values $g.Dets.ToArray()
        $w.ImpactedAssetCount = [long]@($w.ImpactedAssetsList).Count
        $w.SecuritySeverity = Get-RAGpsSeverity $w.Impact
        $w.AssetName = (@($w.ImpactedAssetsList) -join '; ')
        $w.AssetType = $w.Subcategory
        $w.RiskFactor_Consequence = [long]0
        $w.RiskFactor_Probability = $(if ($null -ne $g.MaxProb) { [long]$g.MaxProb } else { [long]0 })
        $w.RiskFactor_Probability_Detailed = (@($w.All_Source_RiskFactor_Probability_Detailed) -join ';')
        $wt = Get-RAGpsWeight -Row $w -Config $Weights
        $w.RiskScore_Weight_Detailed = [string]$wt.Detailed
        $w.RiskScore_Weight_Factor = [long]$wt.Factor
        $w.RiskFactor_Weight = [long]$wt.Factor
        if ($excluded.Contains([string]$w.ConfigurationId)) { continue }
        $o = [ordered]@{}
        foreach ($c in 'SecurityDomain', 'Category', 'Subcategory', 'ConfigurationName', 'ConfigurationId', 'AssetName', 'AssetId', 'AssetType', 'Impact', 'SecuritySeverity',
                       'CriticalityTier', 'CriticalityTierLevel', 'RiskFactor_Consequence', 'RiskFactor_Probability', 'RiskFactor_Probability_Detailed', 'RiskFactorIds',
                       'RiskScore_Weight_Detailed', 'RiskScore_Weight_Factor', 'RiskFactor_Weight', 'cmdbId', 'cmdbName', 'cmdbCriticality', 'cmdbDataSensitivity',
                       'ImpactedAssetCount', 'UniqueIssues', 'ImpactedAssetsList', 'ImpactedAssetPairs', 'IssueList') { $o[$c] = $w[$c] }
        $out.Add([pscustomobject]$o)
    }
    # sort by RiskScore_Weight_Factor desc, RiskFactor_Probability desc, CriticalityTier asc (no tier first), ImpactedAssetCount desc -- stable
    $arr = $out.ToArray()
    if ($arr.Length -gt 1) {
        $n = 0
        $arr = @($arr | ForEach-Object { [pscustomobject]@{ R = $_; N = ($n++) } } |
                 Sort-Object -Property @{ Expression = { [long]$_.R.RiskScore_Weight_Factor }; Descending = $true }, @{ Expression = { [long]$_.R.RiskFactor_Probability }; Descending = $true },
                                       @{ Expression = { if ($null -eq $_.R.CriticalityTier) { [long]::MinValue } else { [long]$_.R.CriticalityTier } }; Descending = $false },
                                       @{ Expression = { [long]$_.R.ImpactedAssetCount }; Descending = $true }, @{ Expression = { [long]$_.N }; Descending = $false } |
                 ForEach-Object { $_.R })
    }
    return , ([object[]]$arr)
}

# ------------------------------------------------------------------------------------------------------------------
#  #1275 (rest) THE COMPILED HELPER -- the per-row work in .NET (pwsh 7: Add-Type in memory, the engine's pattern)
# ------------------------------------------------------------------------------------------------------------------
$script:RAGpsFastUsed = @{ PathRows = 0; PathRowsPs = 0; Detailed = 0; DetailedPs = 0; PeerPs = 0; Threw = 0 }; $script:RAGpsFastWhy = ''; $script:RAGpsFastSaid = $false; $script:RAGpsFastThrowSaid = $false   # how often each way ran (tests, the run note)

function Get-RAGpsFastSource {
    <# PURE. The C# of the helper (one namespace per source hash: a changed source is a new type). #>
    @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Globalization;
using System.Management.Automation;
using System.Numerics;
using System.Reflection;
using System.Text;

namespace SecurityInsight.GraphPathFast.@@NS@@
{
    // #1275 (rest): the per-row work of the attack-path report, compiled. Every method answers exactly what its PowerShell
    // line answers, or says it cannot (returns null / false) -- the caller then runs the PowerShell body for that call.
    public static class Fast
    {
        static readonly CultureInfo Inv = CultureInfo.InvariantCulture;
        // a value PowerShell kept in a hashtable may come wrapped: read the value itself
        static object U(object v) { var p = v as PSObject; return p != null && !(p.BaseObject is PSCustomObject) ? p.BaseObject : v; }
        static object H(Hashtable h, string k) { return U(h[k]); }

        // ---------------------------------------------------------------- sets: ConvertFrom-RAGpsSetText
        public static object[] DecodeSet(string text, int take)
        {
            var set = new HashSet<string>(StringComparer.Ordinal);
            if (text != null)
            {
                int p = 0, len = text.Length;
                while (p < len)
                {
                    int c = text.IndexOf(':', p);
                    if (c <= p) throw new InvalidOperationException("the attack-path slice: a set came back in a form it was not sent in");
                    int n = int.Parse(text.Substring(p, c - p), NumberStyles.None, Inv);
                    if (c + 1 + n > len) throw new InvalidOperationException("the attack-path slice: a set came back shorter than it was sent");
                    set.Add(text.Substring(c + 1, n));
                    p = c + 1 + n;
                }
            }
            var arr = new string[set.Count];
            set.CopyTo(arr);
            Array.Sort(arr, StringComparer.Ordinal);
            if (take > 0)
            {
                int m = Math.Min(take, arr.Length);
                var o = new object[m];
                for (int i = 0; i < m; i++) o[i] = arr[i];
                return o;
            }
            return arr;   // a string[] seen as object[] (Get-RAGpsSortedSet)
        }

        // one packed path row: "<len>:<text>" fields after one another
        public static string[] Unpack(string text, int fields)
        {
            var o = new string[fields];
            int p = 0, len = text == null ? 0 : text.Length;
            for (int f = 0; f < fields; f++)
            {
                int c = p < len ? text.IndexOf(':', p) : -1;
                if (c <= p) throw new InvalidOperationException("the attack-path slice: a path row came back in a form it was not sent in");
                int n = int.Parse(text.Substring(p, c - p), NumberStyles.None, Inv);
                if (c + 1 + n > len) throw new InvalidOperationException("the attack-path slice: a path row came back shorter than it was sent");
                o[f] = text.Substring(c + 1, n);
                p = c + 1 + n;
            }
            if (p != len) throw new InvalidOperationException("the attack-path slice: a path row came back longer than it was sent");
            return o;
        }

        // the comparer a PowerShell [ordered] dictionary was made with (the path rows are made with the same one)
        // (the field that holds it, found once; a template whose comparer is the default answers the default)
        public static string Why = "";
        static FieldInfo cmpField; static bool cmpLooked;
        public static object ComparerOf(OrderedDictionary d)
        {
            if (!cmpLooked)
            {
                cmpLooked = true;
                foreach (var f in typeof(OrderedDictionary).GetFields(BindingFlags.NonPublic | BindingFlags.Instance))
                    if (typeof(IEqualityComparer).IsAssignableFrom(f.FieldType)) { cmpField = f; break; }
            }
            if (cmpField == null) { Why = "the comparer of an ordered dictionary could not be read"; return null; }
            var c = cmpField.GetValue(d);
            return c ?? (object)DBNull.Value;   // DBNull = the default comparer
        }

        // ---------------------------------------------------------------- the Detailed path rows (ConvertTo-RAGpsPathRows)
        // rows: the Paths answer (hashtables R + Cvss). Returns object[] of OrderedDictionary, or null when a row is not
        // what this was written for. other[0] = the rows whose principal is a device of another slice.
        public static object[] DetailedPathRows(object[] rows, object cmpArg, string stType, string stName, string azType, string azName, long[] other)
        {
            if (cmpArg == null) return null;
            IEqualityComparer cmp = cmpArg as IEqualityComparer;   // null here = the default comparer (DBNull came in)
            var outRows = new object[rows.Length];
            long oth = 0;
            for (int i = 0; i < rows.Length; i++)
            {
                var h = U(rows[i]) as Hashtable;
                if (h == null) { Why = "a path row is not a hashtable: " + (rows[i] == null ? "null" : rows[i].GetType().FullName); return null; }
                object r = U(h["R"]), cv = U(h["Cvss"]);
                if (!(r is string)) { Why = "a path row has no packed text"; return null; }
                if (cv != null && !(cv is double)) { Why = "a path row's CVSS is a " + cv.GetType().FullName; return null; }
                foreach (DictionaryEntry de in h) { var v = U(de.Value); if (v is DBNull || v is IDictionary || v is PSObject) { Why = "a path row holds a " + v.GetType().FullName; return null; } }
                var f = Unpack((string)r, 15);
                int ts = int.Parse(f[6], NumberStyles.AllowLeadingSign, Inv);
                if (int.Parse(f[14], NumberStyles.AllowLeadingSign, Inv) == 1) oth++;
                var d = new OrderedDictionary(cmp);
                d.Add("_K", f[0]);
                d.Add("EntryPointDeviceId", f[1]); d.Add("EntryPointDevice", f[2]);
                d.Add("TargetAzureAssetId", f[3]); d.Add("TargetAzureAsset", f[4]); d.Add("TargetLabel", f[5]);
                d.Add("EntryVectors", DecodeSet(f[7], 0));
                d.Add("DeviceEdges", DecodeSet(f[8], 0));
                d.Add("CredentialNodes", DecodeSet(f[9], 10));
                d.Add("FirstHopLabels", DecodeSet(f[10], 0));
                d.Add("ReachedIdentities", DecodeSet(f[11], 0));
                d.Add("ViaRoleScope", f[12]); d.Add("ViaRoleScopeType", f[13]);
                d.Add("MaxCvssScore", cv);
                d.Add("TargetType", ts == 1 ? stType : azType);
                d.Add("AttackPathName", ts == 1 ? stName : azName);
                outRows[i] = d;
            }
            other[0] = oth;
            return outRows;
        }

        // ---------------------------------------------------------------- values as the PowerShell helpers read them
        // Get-RAGpsValue: a column of a row (dictionary or object); DBNull / an empty bag read as null. ok=false: a row of
        // another kind.
        public static object ValueOf(object row, string name)
        {
            if (row == null) return null;
            object v = null;
            var dict = row as IDictionary;
            if (row is PSObject pso && !(pso.BaseObject is PSCustomObject) && pso.BaseObject is IDictionary bd) dict = bd;
            if (dict != null) { if (dict.Contains(name)) v = dict[name]; }
            else { var p = PSObject.AsPSObject(row).Properties[name]; if (p != null) v = p.Value; }
            if (v is DBNull) return null;
            if (v is IDictionary vd && vd.Count == 0) return null;
            if (v is PSObject vp && vp.BaseObject is PSCustomObject)
            {
                int n = 0; foreach (var _ in vp.Properties) { n++; break; }
                if (n == 0) return null;
            }
            return v;
        }

        // ConvertTo-RAGpsKqlString for the values this handles exactly: null, string, bool, a number (not a date); else ok=false
        public static string Kql(object v, out bool ok)
        {
            ok = true;
            if (v == null || v is DBNull) return "";
            if (v is PSObject p) v = p.BaseObject;
            if (v is string s) return s;
            if (v is bool b) return b ? "true" : "false";
            if (v is DateTime) { ok = false; return null; }
            if (v is IFormattable fm) return fm.ToString(null, Inv);
            ok = false; return null;
        }

        static bool IsAscii(string s) { foreach (char c in s) if (c > 127) return false; return true; }

        // ConvertTo-RAGpsInt for strings / int / bool / null; ok=false for anything it cannot answer exactly
        public static object ToKqlInt(object v, out bool ok)
        {
            ok = true;
            if (v == null || v is DBNull) return null;
            if (v is PSObject p) v = p.BaseObject;
            if (v is int) return v;
            if (v is bool b) return b ? 1 : 0;
            if (!(v is string)) { ok = false; return null; }
            string t = ((string)v).Trim();
            if (t.Length == 0) return null;
            double d;
            if (double.TryParse(t, NumberStyles.Float, Inv, out d))
            {
                double tr = Math.Truncate(d);
                if (double.IsNaN(tr) || double.IsInfinity(tr) || tr > int.MaxValue || tr < int.MinValue) { ok = false; return null; }
                return (int)tr;
            }
            if (!IsAscii(t)) { ok = false; return null; }
            if (string.Equals(t, "true", StringComparison.OrdinalIgnoreCase)) return 1;
            if (string.Equals(t, "false", StringComparison.OrdinalIgnoreCase)) return 0;
            return null;
        }

        public static string TierLevel(object tier)
        {
            if (tier == null) return "";
            switch ((int)tier) { case 0: return "Critical - tier 0"; case 1: return "High - tier 1"; case 2: return "Medium - tier 2"; }
            return "Low - tier 3";
        }

        public static string Severity(object cvss, out bool ok)
        {
            ok = true;
            if (cvss == null) return "Low";
            if (!(cvss is double)) { ok = false; return null; }
            double c = (double)cvss;
            if (c >= 9.0) return "Very High";
            if (c >= 7.0) return "High";
            if (c >= 5.0) return "Medium-High";
            if (c >= 3.0) return "Medium";
            return "Low";
        }

        // one target CI row (the peer columns), or null when a value is not one this answers exactly
        public static Hashtable PeerMemo(object pe)
        {
            bool ok;
            object tTier = ValueOf(pe, "peer_tier"), tId = ValueOf(pe, "peer_cmdb_id"), tName = ValueOf(pe, "peer_cmdb_name");
            object tCrit = ValueOf(pe, "peer_cmdb_criticality"), tSens = ValueOf(pe, "peer_cmdb_data_sensitivity");
            var h = new Hashtable();
            h["TTier"] = tTier; h["TId"] = tId; h["TName"] = tName; h["TCrit"] = tCrit; h["TSens"] = tSens;
            h["CmdbId"] = Kql(tId, out ok); if (!ok) return null;
            h["CmdbName"] = Kql(tName, out ok); if (!ok) return null;
            h["CmdbCrit"] = Kql(tCrit, out ok); if (!ok) return null;
            h["CmdbSens"] = Kql(tSens, out ok); if (!ok) return null;
            object tier = ToKqlInt(tTier, out ok); if (!ok) return null;
            h["Tier"] = tier; h["Level"] = TierLevel(tier);
            h["RawTTier"] = Kql(tTier, out ok); if (!ok) return null;
            return h;
        }

        static string PsString(object v, out bool ok)
        {
            ok = true;
            if (v == null) return "";
            if (v is string s) return s;
            ok = false; return null;
        }

        // ---------------------------------------------------------------- the Detailed rows (ConvertTo-RAGpsDetailedRows)
        // The fast way of the PowerShell function, row for row, with the device / CI / target CI values worked out by the
        // caller (eMemo / lMemo / peMemo, keyed by the row object; nullE / nullL / nullPe stand for "no row"). Weights:
        // wKind 0 none, 1 over, 2 link, 3 base, 4 path; wCanon the column; wMap value -> multiplier (long) or a marker
        // object (the value cannot be converted: the caller then runs PowerShell); wDef the default the same way. Returns
        // object[] of PSObject rows, in the order the PowerShell loop makes them, or null when this cannot answer exactly.
        public static object[] DetailedRows(object[] paths, IDictionary enrich, IDictionary linkIndex, IDictionary peerIndex,
                                            IDictionary eMemo, IDictionary lMemo, IDictionary peMemo, object nullE, object nullL, object nullPe,
                                            string[] linkCols, string[] mustNotHave, HashSet<string> excluded,
                                            bool weighted, string[] wField, int[] wKind, string[] wCanon, Dictionary<string, object>[] wMap, object[] wDef,
                                            int combine, bool capOn, long cap, object marker)
        {
            Why = "a value of a path, CI or weight the helper does not answer exactly";
            var outRows = new List<object>(paths.Length);
            var pd = new Dictionary<string, string>(StringComparer.Ordinal);
            object mk = U(marker);
            bool ok;
            foreach (var po in paths)
            {
                var p = U(po) as OrderedDictionary;
                if (p == null) return null;
                foreach (var c in linkCols) if (p.Contains(c)) return null;
                foreach (var c in mustNotHave) if (p.Contains(c)) return null;
                object sub = p["TargetType"], cfgName = p["AttackPathName"];
                string tid = PsString(p["TargetAzureAssetId"], out ok); if (!ok) return null;
                string tnm = PsString(p["TargetAzureAsset"], out ok); if (!ok) return null;
                string epd = PsString(p["EntryPointDevice"], out ok); if (!ok) return null;
                string epid = PsString(p["EntryPointDeviceId"], out ok); if (!ok) return null;
                if (sub != null && !(sub is string)) return null;
                string tgt = tid; if (sub is string st && string.Equals(st, "Storage account", StringComparison.OrdinalIgnoreCase) && IsAscii(st)) tgt = tnm;
                else if (sub is string st2 && !IsAscii(st2)) return null;
                string cfgId = epd + "->" + tgt;
                object impact = p["MaxCvssScore"];
                string severity = Severity(impact, out ok); if (!ok) return null;
                string targetKey = tid.ToLowerInvariant();
                IList peers = null;
                if (targetKey.Length > 0 && peerIndex.Contains(targetKey)) peers = (IList)U(peerIndex[targetKey]);
                if (peers == null) peers = new object[] { null };
                bool excludedP = excluded.Contains(cfgId);
                object kk = p["_K"]; string k = kk == null ? "" : kk as string; if (k == null) return null;
                IList enr = null;
                if (enrich != null && enrich.Contains(k)) { var l0 = (IList)U(enrich[k]); if (l0.Count > 0) enr = l0; }
                if (enr == null) enr = new object[] { null };
                foreach (var e in enr)
                {
                    var em = (Hashtable)U(eMemo[e ?? nullE]); if (em == null) return null;
                    object nodeId = e != null ? p["EntryPointDeviceId"] : null;
                    foreach (var l in (IList)H(em, "Links"))
                    {
                        var lm = (Hashtable)U(lMemo[l ?? nullL]); if (lm == null) return null;
                        if ((bool)H(lm, "Out")) continue;
                        string an = (string)H(lm, "An");
                        string assetName = an.Length != 0 ? an : epd;
                        string assetId;
                        if (!(bool)H(lm, "CiEmpty")) assetId = (string)H(lm, "CiStr");
                        else if (!(bool)H(em, "DkEmpty")) assetId = (string)H(em, "Dk");
                        else assetId = epid.ToLowerInvariant();
                        long cnt = H(em, "RfCount") == null ? 0L : (long)H(em, "RfCount");
                        long prob = cnt + (long)(int)H(lm, "CfCount");
                        string pk = H(em, "No").ToString() + "|" + H(lm, "No").ToString();
                        string probDet;
                        if (!pd.TryGetValue(pk, out probDet))
                        {
                            var a = (string[])H(em, "RfStr"); var b = (string[])H(lm, "CnStr");
                            var arr = new string[a.Length + b.Length];
                            Array.Copy(a, 0, arr, 0, a.Length); Array.Copy(b, 0, arr, a.Length, b.Length);
                            Array.Sort(arr, StringComparer.Ordinal);
                            probDet = string.Join(";", arr); pd[pk] = probDet;
                        }
                        string assetType = (string)H(lm, "AssetType"), rfIds = (string)H(lm, "RfIds");
                        foreach (var pe in peers)
                        {
                            var pm = (Hashtable)U(peMemo[pe ?? nullPe]); if (pm == null) return null;
                            long factor = 100; string detailed = "";
                            if (weighted)
                            {
                                var mults = new List<long>(wField.Length); var parts = new List<string>();
                                for (int w = 0; w < wField.Length; w++)
                                {
                                    string raw;
                                    switch (wKind[w])
                                    {
                                        case 1:
                                            switch (wCanon[w])
                                            {
                                                case "Target_Tier": raw = (string)H(pm, "RawTTier"); break;
                                                case "Target_cmdbId": case "cmdbId": raw = (string)H(pm, "CmdbId"); break;
                                                case "Target_cmdbName": case "cmdbName": raw = (string)H(pm, "CmdbName"); break;
                                                case "Target_cmdbCriticality": case "cmdbCriticality": raw = (string)H(pm, "CmdbCrit"); break;
                                                case "Target_cmdbDataSensitivity": case "cmdbDataSensitivity": raw = (string)H(pm, "CmdbSens"); break;
                                                case "CriticalityTier": raw = Kql(H(pm, "Tier"), out ok); break;
                                                case "CriticalityTierLevel": raw = (string)H(pm, "Level"); break;
                                                case "SecurityDomain": raw = "Endpoint"; break;
                                                case "Category": raw = "AttackPath_VulnerableDeviceToAzure"; break;
                                                case "Subcategory": raw = (string)sub ?? ""; break;
                                                case "ConfigurationName": raw = Kql(cfgName, out ok); if (!ok) return null; break;
                                                case "ConfigurationId": raw = cfgId; break;
                                                case "AssetName": raw = assetName; break;
                                                case "AssetId": raw = assetId; break;
                                                case "AssetType": raw = assetType; break;
                                                case "Impact": raw = Kql(impact, out ok); if (!ok) return null; break;
                                                case "SecuritySeverity": raw = severity; break;
                                                case "RiskFactor_Consequence": raw = "0"; break;
                                                case "RF_P_RiskFactorsCount": raw = Kql(H(em, "RfCount"), out ok); break;
                                                case "RF_P_CiFactors": raw = (string)H(lm, "RawCf"); break;
                                                case "RF_P_CiFactorNames": raw = (string)H(lm, "RawCn"); break;
                                                case "RiskFactorIds": raw = rfIds; break;
                                                case "RiskFactor_Probability": raw = prob.ToString(Inv); break;
                                                case "RiskFactor_Probability_Detailed": raw = probDet; break;
                                                default: return null;
                                            }
                                            break;
                                        case 2: raw = (string)U(((Hashtable)H(lm, "RawVals"))[wCanon[w]]); if (raw == null) return null; break;
                                        case 3:
                                            switch (wCanon[w])
                                            {
                                                case "NodeId": raw = Kql(nodeId, out ok); if (!ok) return null; break;
                                                case "DeviceKey": raw = (string)H(em, "RawDk"); break;
                                                case "RiskFactorSet": raw = (string)H(em, "RawRfs"); break;
                                                default: raw = targetKey; break;
                                            }
                                            break;
                                        case 4:
                                            if (!string.Equals(wField[w], "_K", StringComparison.OrdinalIgnoreCase) && p.Contains(wField[w]))
                                            {
                                                var pv = p[wField[w]];
                                                if (pv is IDictionary || pv is PSObject || (pv is IEnumerable && !(pv is string))) return null;
                                                raw = Kql(pv, out ok); if (!ok) return null;
                                            }
                                            else raw = "";
                                            break;
                                        default: raw = ""; break;
                                    }
                                    string key = raw.Trim(' ').ToLowerInvariant();
                                    object hit;
                                    long m;
                                    if (wMap[w].TryGetValue(key, out hit)) { hit = U(hit); if (ReferenceEquals(hit, mk)) return null; m = (long)hit; }
                                    else { var dv = U(wDef[w]); if (ReferenceEquals(dv, mk)) return null; m = (long)dv; }
                                    mults.Add(m);
                                    if (m != 100) parts.Add(wField[w] + "=" + raw);
                                }
                                long x = 100;
                                if (combine == 1) { foreach (var m in mults) if (m > x) x = m; }
                                else if (combine == 2) { foreach (var m in mults) x += (m - 100); }
                                else
                                {
                                    int n = mults.Count;
                                    if (n == 1) x = mults[0];
                                    else if (n > 1)
                                    {
                                        var prod = BigInteger.One; foreach (var m in mults) prod *= new BigInteger(m);
                                        var div = BigInteger.Pow(new BigInteger(100), n - 1);
                                        var q = BigInteger.Divide(prod, div);
                                        if (q > long.MaxValue || q < long.MinValue) return null;
                                        x = (long)q;
                                    }
                                }
                                if (capOn && cap < x) x = cap;
                                factor = x; detailed = string.Join(";", parts);
                            }
                            if (excludedP) continue;
                            var o = new PSObject();
                            var ps = o.Properties;
                            ps.Add(new PSNoteProperty("SecurityDomain", "Endpoint"));
                            ps.Add(new PSNoteProperty("Category", "AttackPath_VulnerableDeviceToAzure"));
                            ps.Add(new PSNoteProperty("Subcategory", sub));
                            ps.Add(new PSNoteProperty("ConfigurationName", cfgName));
                            ps.Add(new PSNoteProperty("ConfigurationId", cfgId));
                            ps.Add(new PSNoteProperty("AssetName", assetName));
                            ps.Add(new PSNoteProperty("AssetId", assetId));
                            ps.Add(new PSNoteProperty("AssetType", assetType));
                            ps.Add(new PSNoteProperty("Impact", impact));
                            ps.Add(new PSNoteProperty("SecuritySeverity", severity));
                            ps.Add(new PSNoteProperty("CriticalityTier", H(pm, "Tier")));
                            ps.Add(new PSNoteProperty("CriticalityTierLevel", H(pm, "Level")));
                            ps.Add(new PSNoteProperty("RiskFactor_Consequence", 0L));
                            ps.Add(new PSNoteProperty("RiskFactor_Probability", prob));
                            ps.Add(new PSNoteProperty("RiskFactor_Probability_Detailed", probDet));
                            ps.Add(new PSNoteProperty("RiskFactorIds", rfIds));
                            ps.Add(new PSNoteProperty("RiskScore_Weight_Detailed", detailed));
                            ps.Add(new PSNoteProperty("RiskScore_Weight_Factor", factor));
                            ps.Add(new PSNoteProperty("RiskFactor_Weight", factor));
                            ps.Add(new PSNoteProperty("cmdbId", H(pm, "CmdbId")));
                            ps.Add(new PSNoteProperty("cmdbName", H(pm, "CmdbName")));
                            ps.Add(new PSNoteProperty("cmdbCriticality", H(pm, "CmdbCrit")));
                            ps.Add(new PSNoteProperty("cmdbDataSensitivity", H(pm, "CmdbSens")));
                            ps.Add(new PSNoteProperty("EntryPointDevice", p["EntryPointDevice"]));
                            ps.Add(new PSNoteProperty("EntryVectors", p["EntryVectors"]));
                            ps.Add(new PSNoteProperty("ReachedIdentities", p["ReachedIdentities"]));
                            ps.Add(new PSNoteProperty("TargetAzureAsset", p["TargetAzureAsset"]));
                            ps.Add(new PSNoteProperty("ViaRoleScope", p["ViaRoleScope"]));
                            ps.Add(new PSNoteProperty("ViaRoleScopeType", p["ViaRoleScopeType"]));
                            ps.Add(new PSNoteProperty("MaxCvssScore", p["MaxCvssScore"]));
                            ps.Add(new PSNoteProperty("CredentialNodes", p["CredentialNodes"]));
                            outRows.Add(o);
                        }
                    }
                }
            }
            Why = "";
            return outRows.ToArray();
        }

        // the distinct target keys of the paths (the peer rows the caller works out)
        public static string[] TargetKeys(object[] paths)
        {
            var s = new HashSet<string>(StringComparer.Ordinal); var o = new List<string>();
            foreach (var po in paths)
            {
                var p = po as IDictionary; if (p == null) continue;
                var t = p["TargetAzureAssetId"] as string; if (t == null) continue;
                var k = t.ToLowerInvariant(); if (k.Length > 0 && s.Add(k)) o.Add(k);
            }
            return o.ToArray();
        }
    }
}

'@
}

function Get-RAGpsFastType {
    <#
        The compiled helper type, or $null (then every caller runs its PowerShell body, which gives the same rows). Built
        once per process (pwsh 7 only), found by its NAME (a hash of the source). $global:SI_RAGpsFastOff = $true leaves
        it out (the tests run both ways). -Reason: the build error when it failed.
    #>
    param([switch]$Reason)
    if ($Reason) { return [string]$script:RAGpsFastError }
    if ($PSVersionTable.PSEdition -ne 'Core' -or $global:SI_RAGpsFastOff -or $script:RAGpsFastBroken) { return $null }
    if ($null -ne $script:RAGpsFastTypeObj) { return $script:RAGpsFastTypeObj }
    $src = Get-RAGpsFastSource
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = ([System.BitConverter]::ToString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($src))) -replace '-', '').Substring(0, 20) } finally { $sha.Dispose() }
    $name = 'SecurityInsight.GraphPathFast.H' + $h + '.Fast'
    $t = $name -as [type]
    if ($null -eq $t) {
        try { Add-Type -TypeDefinition $src.Replace('@@NS@@', 'H' + $h) -Language CSharp -ErrorAction Stop }
        catch { $script:RAGpsFastBroken = $true; $script:RAGpsFastError = $_.Exception.Message; return $null }
        $t = $name -as [type]
    }
    $script:RAGpsFastTypeObj = $t
    return $t
}

function Get-RAGpsFastNotThere {
    <# PURE. Why the compiled helper is not there (for the run's note). #>
    if ($PSVersionTable.PSEdition -ne 'Core') { return 'it is built only in PowerShell 7' }
    if ($global:SI_RAGpsFastOff) { return 'it is turned off (SI_RAGpsFastOff)' }
    $r = [string]$script:RAGpsFastError
    if ($r) { return ('it could not be built: ' + $r) }
    return 'it could not be built'
}

function Add-RAGpsFastFallback {
    <# A slice part made in PowerShell, not by the compiled helper (-Part PathRowsPs | DetailedPs), and why -- counted for the
       run's note (Write-RAGpsFastNote). The rows are the same; only the time is not. #>
    param([Parameter(Mandatory)][string]$Part, [string]$Why = '')
    $script:RAGpsFastUsed[$Part] = [long]$script:RAGpsFastUsed[$Part] + 1
    if ($Why -and -not $script:RAGpsFastWhy) { $script:RAGpsFastWhy = $Why }
}

function Write-RAGpsFastThrow {
    <# The compiled helper threw on one call (a value of a type it was not written for): the caller makes that call's rows in
       PowerShell -- the same rows. The first throw of the process is a WARNING at once (with what threw); every one is
       counted for the run's note (Write-RAGpsFastNote). -Warn { param($Text) } is a seam. Never throws. #>
    param([string]$What, $Err, [scriptblock]$Warn)
    try {
        $m = $(if ($null -ne $Err -and $null -ne $Err.Exception) { [string]$Err.Exception.Message } else { [string]$Err })
        $script:RAGpsFastUsed['Threw'] = [long]$script:RAGpsFastUsed['Threw'] + 1
        if (-not $script:RAGpsFastWhy) { $script:RAGpsFastWhy = ('the compiled helper failed on {0}: {1}' -f $What, $m) }
        if (-not $script:RAGpsFastThrowSaid) {
            $script:RAGpsFastThrowSaid = $true
            $text = ('the attack-path report: the compiled helper failed on {0} of a slice -- that slice is built in PowerShell (the same rows, slower): {1}' -f $What, $m)
            if ($Warn) { & $Warn $text } elseif (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue) { Write-Warn2 $text }
        }
    } catch { }
}

function Write-RAGpsFastNote {
    <#
        Once per process (a worker, the single job, the producer): when slices of the attack-path report were made in
        PowerShell and not by the compiled helper -- the same rows, many times slower (an image update that breaks the
        helper would otherwise only show as a slow report) -- ONE warning with the reason and the counts, and phase rows
        with the counts (cfg.StepPhaseTime). Nothing when every slice used the helper. -Warn { param($Text) } and
        -Phase { param($Phase, $Rows) } are seams. Never throws.
    #>
    param($Stream, [scriptblock]$Warn, [scriptblock]$Phase)
    try {
        if ($script:RAGpsFastSaid) { return }
        $u = $script:RAGpsFastUsed
        $pr = [long]$u['PathRowsPs']; $dr = [long]$u['DetailedPs']; $ci = [long]$u['PeerPs']
        if (($pr + $dr + $ci) -eq 0) { return }
        $script:RAGpsFastSaid = $true
        if ($null -eq $Stream) { $Stream = $script:RAStream }
        $why = [string]$script:RAGpsFastWhy; if (-not $why) { $why = 'a value it does not answer exactly' }
        $text = [string]::Format([System.Globalization.CultureInfo]::InvariantCulture,
            "the attack-path report from vulnerable devices to Azure was built partly without its compiled helper -- the same rows, many times slower: {0:N0} slice(s) read their paths and {1:N0} slice(s) built their rows in PowerShell, and {2:N0} target CI row(s) were read in PowerShell; why: {3}", $pr, $dr, $ci, $why)
        if ($Warn) { & $Warn $text } elseif (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue) { Write-Warn2 $text }
        $rowOf = $Phase
        if (-not $rowOf) { $rowOf = { param($ph, $n) if (Get-Command -Name Write-RAStepPhaseRow -ErrorAction SilentlyContinue) { Write-RAStepPhaseRow -Stream $Stream -Phase $ph -Seconds 0 -Rows $n } } }
        & $rowOf 'attack-path report: slices built without the compiled helper' ($pr + $dr)
        & $rowOf 'attack-path report: target CI rows read without the compiled helper' $ci
    } catch { }
}

function ConvertFrom-RAGpsPackedRow {
    <# PURE. One packed path row (Get-RAGpsSliceSql Paths: "<UTF-16 length>:<text>" per column) -> its -Fields texts.
       A text that is not that form throws (never a row read short). #>
    param([AllowNull()][AllowEmptyString()][string]$Text, [int]$Fields = 15)
    $o = New-Object 'string[]' $Fields
    $t = [string]$Text; $q = 0; $len = $t.Length
    for ($f = 0; $f -lt $Fields; $f++) {
        $c = -1; if ($q -lt $len) { $c = $t.IndexOf([char]':', $q) }
        if ($c -le $q) { throw 'the attack-path slice: a path row came back in a form it was not sent in' }
        $n = [int]::Parse($t.Substring($q, $c - $q), [System.Globalization.NumberStyles]::None, [System.Globalization.CultureInfo]::InvariantCulture)
        if ($c + 1 + $n -gt $len) { throw 'the attack-path slice: a path row came back shorter than it was sent' }
        $o[$f] = $t.Substring($c + 1, $n)
        $q = $c + 1 + $n
    }
    if ($q -ne $len) { throw 'the attack-path slice: a path row came back longer than it was sent' }
    return , $o
}

function Test-RAGpsAnyKindNone {
    <# PURE. Whether a weight field reads a column no row can have (its name is empty: the PowerShell way throws there, as the query's generator never writes it). #>
    param($Fields)
    if ($null -eq $Fields) { return $false }
    foreach ($f in $Fields) { if ([string]$f.Kind -eq 'none') { return $true } }
    return $false
}

function Invoke-RAGpsFastDetailed {
    <#
        ConvertTo-RAGpsDetailedRows' fast way through the compiled helper: the device rows, their CI rows and the target CI
        rows are worked out ONCE here, by the same PowerShell helpers as the PowerShell loop (a target CI row by the helper
        where its values are plain text, else here); the loop over the rows then runs in .NET. Returns the rows, or $null
        when the helper cannot answer a value exactly (the caller then makes every row in PowerShell).
    #>
    param([Parameter(Mandatory)]$Fx, [object[]]$Paths, $Enrich, $Link, $Peer, [string[]]$LinkCols, $ColOf, $Excluded, [bool]$Weighted, $Plan, $WFields)
    $refCmp = [System.Collections.Generic.ReferenceEqualityComparer]::Instance
    $eMemo = New-Object 'System.Collections.Generic.Dictionary[object,object]' ($refCmp)
    $lMemo = New-Object 'System.Collections.Generic.Dictionary[object,object]' ($refCmp)
    $peMemo = New-Object 'System.Collections.Generic.Dictionary[object,object]' ($refCmp)
    $nullE = New-Object object; $nullL = New-Object object; $nullPe = New-Object object
    $no = 0
    $get = { param($vals, $n) if ($null -eq $ColOf[$n]) { $null } else { $vals[$ColOf[$n]] } }
    $eRows = New-Object System.Collections.Generic.List[object]; $eRows.Add($null)
    if ($null -ne $Enrich) { foreach ($lst in $Enrich.Values) { foreach ($e in $lst) { $eRows.Add($e) } } }
    foreach ($e in $eRows) {
        $ek = $(if ($null -eq $e) { $nullE } else { $e })
        if ($eMemo.ContainsKey($ek)) { continue }
        $no++
        if ($null -ne $e) { $dk = [string](Get-RAGpsValue -Row $e -Name 'DeviceKey'); $rfs = ConvertTo-RAGpsArray (Get-RAGpsValue -Row $e -Name 'RiskFactorSet') } else { $dk = $null; $rfs = $null }
        $lk = @($null); $l1 = $null
        if (-not (Test-RAGpsEmpty $dk) -and $Link.Index.TryGetValue([string]$dk, [ref]$l1)) { $lk = @($l1.ToArray()) }
        $rfStr = New-Object System.Collections.Generic.List[string]
        foreach ($v in @($rfs)) { if ($null -ne $v) { $rfStr.Add((ConvertTo-RAGpsKqlString $v)) } }
        $eMemo[$ek] = @{ No = $no; Dk = $dk; DkEmpty = [bool](Test-RAGpsEmpty $dk); RfCount = $(if ($null -ne $rfs) { [long]@($rfs).Count } else { $null }); Links = [object[]]$lk
                         RfStr = [string[]]$rfStr.ToArray(); RawDk = [string](ConvertTo-RAGpsKqlString $dk); RawRfs = [string](ConvertTo-RAGpsKqlString $rfs) }
        foreach ($l in $lk) {
            $lkk = $(if ($null -eq $l) { $nullL } else { $l })
            if ($lMemo.ContainsKey($lkk)) { continue }
            $no++
            $vals = @{}; foreach ($c in $LinkCols) { $vals[[string]$c] = Get-RAGpsValue -Row $l -Name ([string]$c) }
            $inScope = ConvertTo-RAGpsBool (Get-RAGpsValue -Row $l -Name 'si_in_scope_')
            $ci = & $get $vals 'si_ci_id'
            $cf = ConvertTo-RAGpsArray (& $get $vals 'si_rf_p'); if ($null -eq $cf) { $cf = @() }
            $cn = ConvertTo-RAGpsArray (& $get $vals 'si_rf_names_'); if ($null -eq $cn) { $cn = @() }
            $ids = New-Object System.Collections.Generic.List[string]
            foreach ($v in @($cf)) { $ids.Add((ConvertTo-RAGpsKqlString $v)) }
            $cnStr = New-Object System.Collections.Generic.List[string]
            foreach ($v in @($cn)) { if ($null -ne $v) { $cnStr.Add((ConvertTo-RAGpsKqlString $v)) } }
            $raw = @{}; foreach ($c in $LinkCols) { $raw[[string]$c] = [string](ConvertTo-RAGpsKqlString $vals[[string]$c]) }
            $lMemo[$lkk] = @{ No = $no; Out = [bool]($null -ne $inScope -and -not $inScope); An = [string](ConvertTo-RAGpsKqlString (& $get $vals 'si_asset_name')); CiStr = [string]$ci; CiEmpty = [bool](Test-RAGpsEmpty $ci)
                              AssetType = [string]$(if ((ConvertTo-RAGpsKqlString (& $get $vals 'si_class')) -ne '') { 'Endpoint' } else { 'Device' }); CfCount = [int]@($cf).Count
                              RfIds = [string]($ids -join ';'); CnStr = [string[]]$cnStr.ToArray(); RawCf = [string](ConvertTo-RAGpsKqlString ([object[]]@($cf))); RawCn = [string](ConvertTo-RAGpsKqlString ([object[]]@($cn))); RawVals = $raw }
        }
    }
    # the target CI rows the paths reach
    $peRows = New-Object System.Collections.Generic.List[object]; $peRows.Add($null)
    foreach ($k in $Fx::TargetKeys($Paths)) { $l2 = $null; if ($Peer.Index.TryGetValue($k, [ref]$l2)) { foreach ($pe in $l2) { $peRows.Add($pe) } } }
    foreach ($pe in $peRows) {
        $pkk = $(if ($null -eq $pe) { $nullPe } else { $pe })
        if ($peMemo.ContainsKey($pkk)) { continue }
        $pm = $Fx::PeerMemo($pe)
        if ($null -eq $pm) {
            $script:RAGpsFastUsed['PeerPs']++
            $tTier = Get-RAGpsValue -Row $pe -Name 'peer_tier'; $tId = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_id'; $tName = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_name'
            $tCrit = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_criticality'; $tSens = Get-RAGpsValue -Row $pe -Name 'peer_cmdb_data_sensitivity'
            $tier = ConvertTo-RAGpsInt $tTier
            $pm = @{ TTier = $tTier; TId = $tId; TName = $tName; TCrit = $tCrit; TSens = $tSens; CmdbId = [string](ConvertTo-RAGpsKqlString $tId); CmdbName = [string](ConvertTo-RAGpsKqlString $tName)
                     CmdbCrit = [string](ConvertTo-RAGpsKqlString $tCrit); CmdbSens = [string](ConvertTo-RAGpsKqlString $tSens); Tier = $(if ($null -eq $tier) { $null } else { [int]$tier })
                     Level = [string](Get-RAGpsTierLevel $tier); RawTTier = [string](ConvertTo-RAGpsKqlString $tTier) }
        }
        $peMemo[$pkk] = $pm
    }
    # the weights, made ready for the helper (a value that does not convert is a marker: the helper then says it cannot)
    $marker = New-Object object
    $n = 0; if ($null -ne $WFields) { $n = [int]$WFields.Count }
    $wf = [string[]]::new($n); $wk = [int[]]::new($n); $wc = [string[]]::new($n)
    $wm = [System.Collections.Generic.Dictionary[string,object][]]::new($n); $wd = [object[]]::new($n)
    $combine = 0; $capOn = $false; $cap = 0L
    if ($Weighted) {
        for ($i = 0; $i -lt $n; $i++) {
            $x = $WFields[$i]; $f = $Plan.Fields[$i]
            $wf[$i] = [string]$x.Field; $wc[$i] = [string]$x.Canon
            $wk[$i] = switch ([string]$x.Kind) { 'over' { 1 } 'link' { 2 } 'base' { 3 } 'path' { 4 } default { 0 } }
            $d = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([System.StringComparer]::Ordinal)
            foreach ($kv in $f.Map.GetEnumerator()) { $m = $marker; try { $m = [long][int]([double]$kv.Value) } catch { $m = $marker }; $d[$kv.Key] = $m }
            $wm[$i] = $d
            try { $def = 100.0; if ($null -ne $f.Default -and -not [string]::IsNullOrWhiteSpace([string]$f.Default)) { $def = [double]$f.Default }; $wd[$i] = [long][int]$def } catch { $wd[$i] = $marker }
        }
        $combine = switch ([string]$Plan.Config.Combine) { 'max' { 1 } 'sum-of-deltas' { 2 } default { 0 } }
        try { if ([double]$Plan.Config.MaxMultiplier -gt 0) { $capOn = $true; $cap = [long][int]([double]$Plan.Config.MaxMultiplier) } } catch { return $null }
    }
    $must = [string[]]@('si_asset_name', 'si_ci_id', 'si_class', 'si_rf_p', 'si_rf_names_', 'NodeId', 'DeviceKey', 'RiskFactorSet', 'TargetKey')
    $enrichArg = $null; if ($null -ne $Enrich) { $enrichArg = [System.Collections.IDictionary]$Enrich }
    return $Fx::DetailedRows([object[]]$Paths, $enrichArg, [System.Collections.IDictionary]$Link.Index, [System.Collections.IDictionary]$Peer.Index, $eMemo, $lMemo, $peMemo, $nullE, $nullL, $nullPe,
                             [string[]]@($LinkCols), $must, $Excluded, $Weighted, $wf, $wk, $wc, $wm, $wd, [int]$combine, [bool]$capOn, [long]$cap, $marker)
}
# ------------------------------------------------------------------------------------------------------------------
#  THE HOOK: Invoke-GraphHuntingQuery asks here first
# ------------------------------------------------------------------------------------------------------------------
function Test-RAGraphStageNeeded {
    <# PURE. Whether any of -Queries is the attack-path query this port answers (the producer then loads the graph before
       its workers start). #>
    param([AllowEmptyCollection()][string[]]$Queries = @())
    foreach ($q in @($Queries)) { if ($q -and $q.IndexOf($script:RAGpsMatchLine) -ge 0) { return $true } }
    return $false
}

function Get-RAGpsLetRows {
    <# The rows of the query's lookup -Name (one of its CI blocks), read once per run through the engine's own lookup cache
       (Get-SIHybridLetRows -- the same rows the query would have carried). @{ Rows; Columns }. #>
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][string]$Name)
    $rx = '(?ms)\blet\s+(?<var>' + [regex]::Escape($Name) + ')\s*=\s*(?<body>[^;]*?\bSI_[A-Za-z]+(?:_Profile)?_CL\b[^;]*?);'
    $m = [regex]::Match($Query, $rx)
    if (-not $m.Success) { throw (New-RALookupUnavailableError -Message ('a lookup this report needs could not be read -- {0} is not in the query' -f $Name)) }
    $ws = if (-not [string]::IsNullOrWhiteSpace([string]$global:SI_WorkspaceResourceId)) { [string]$global:SI_WorkspaceResourceId } else { [string]$global:WorkspaceResourceId }
    try { $got = Get-SIHybridLetRows -VarName $Name -BodyKql $m.Groups['body'].Value -WorkspaceResourceId $ws }
    catch { $e = ConvertTo-RALookupUnavailableError -What ('its lookup {0}' -f $Name) -Err $_; if ($e) { throw $e }; throw }
    $cols = @()
    if ($got.ColumnTypes -is [System.Collections.IDictionary] -and $got.ColumnTypes.Count -gt 0) { $cols = @($got.ColumnTypes.Keys) }
    return @{ Rows = @($got.Rows); Columns = $cols; Source = $got.Rows }
}

function Get-RAGraphStagePlan {
    <# Whether THIS hunting call is the attack-path report this port answers: $null = it runs as before. The shape is read
       from the text (Get-RAGpsQueryShape); a query that is not exactly the one this port reproduces is said once per report
       and runs as before. Needs the result in the database (it always is in v3). #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Query)
    if ($Query.IndexOf($script:RAGpsMatchLine) -lt 0) { return $null }
    $shape = Get-RAGpsQueryShape -Query $Query
    if (-not $shape.Ok) {
        $key = [string]$shape.Why
        if (-not $script:RAGpsShapeSaid.ContainsKey($key)) {
            $script:RAGpsShapeSaid[$key] = $true
            # #1303: the run's graph is in the database and this query does not use it -- the heavy path runs again in every
            # slice, which is what the stored graph exists to prevent: a WARNING, never a quiet INFO line
            if ($null -ne $script:RAGpsSet) {
                if (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue) {
                    Write-Warn2 ('the attack-path graph of this run is in the database, but this query does not use it and is asked of advanced hunting as before (every part builds the whole graph again): {0}' -f $shape.Why)
                }
            } elseif (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) {
                Write-Info ('the attack-path query is asked of advanced hunting as before: {0}' -f $shape.Why)
            }
        }
        return $null
    }
    if (-not $script:RAStreamOn -or $null -eq $script:RAStream) {
        if (-not $script:RAGpsShapeSaid.ContainsKey('nosql') -and (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue)) {
            $script:RAGpsShapeSaid['nosql'] = $true
            Write-Warn2 'the attack-path query is asked of advanced hunting as before in this run: its graph is joined in the database, and this run keeps its result in memory'
        }
        return $null
    }
    return $shape
}

function Invoke-RAGraphStageAnswer {
    <#
        The hunting call answered from the run's graph in SQL: the slice's paths, then the rest of the query (the CI lookups
        are read through the engine's own lookup cache, once per run). A count is the count of the same rows; a group count
        the distinct groups of the same rows. Returns what the report loop reads ([pscustomobject]@{ _SIDirectRows }).
        -Data / -Link / -Peer are seams for tests.
    #>
    param([Parameter(Mandatory)][hashtable]$Plan, [string]$ReportName = '', $Data, $Link, $Peer)
    # #1310 (SUP-2026-00674): a WHOLE count of the Detailed report is counted in the report's own slices
    # ($script:RAGpsCountSlices, set by Invoke-RAReadCount for the time of its count) -- never as one build of every path
    $__cs = [long]$script:RAGpsCountSlices
    if ($null -eq $Data -and [string]$Plan.Kind -eq 'count' -and [string]$Plan.Grain -eq 'Detailed' -and [long]$Plan.Count -le 1 -and [long]$Plan.RowCount -le 1 -and $__cs -gt 1) {
        return (Invoke-RAGraphStageSlicedCount -Plan $Plan -Slices $__cs -Link $Link -Peer $Peer)
    }
    $set = $null
    if ($null -eq $Data) {
        $set = Sync-RAGraphStage -Stream $script:RAStream
        $Data = Get-RAGpsSliceData -Stream $script:RAStream -RunNo ([int]$set.RunNo) -Count $Plan.Count -Index $Plan.Index -Grain $Plan.Grain
    }
    $pr = ConvertTo-RAGpsPathRows -Data $Data -Grain $Plan.Grain -Count $Plan.Count -Index $Plan.Index
    if ($null -eq $Link) { $Link = Get-RAGpsCiIndexOnce -Query $Plan.Body -Name '_ciLink' -Key '_ciKey' }
    if ($Plan.Grain -eq 'Detailed') {
        if ($null -eq $Peer) { $Peer = Get-RAGpsCiIndexOnce -Query $Plan.Body -Name '_ciPeer' -Key '_peerKey' }
        $rows = ConvertTo-RAGpsDetailedRows -Paths $pr.Rows -Enrich $Data.Enrich -Link $Link -Peer $Peer -Weights $Plan.Weights -FinalIds $Plan.FinalIds
    } else {
        $rows = ConvertTo-RAGpsSummaryRows -Paths $pr.Rows -Enrich $Data.Enrich -Link $Link -Weights $Plan.Weights -FinalIds $Plan.FinalIds
    }
    if ([long]$Plan.RowCount -gt 1) { $rows = @($rows | Where-Object { (Get-RAGpsRowSplitPart -Row $_ -RowCount $Plan.RowCount) -eq [long]$Plan.RowIndex }) }
    # #1303: said once per report and process -- the proof in the run log that the slices use the stored graph
    $__said = 'used|' + [string]$Plan.Grain
    if (-not $script:RAGpsShapeSaid.ContainsKey($__said)) {
        $script:RAGpsShapeSaid[$__said] = $true
        if (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) {
            Write-Info ('the attack-path report ({0}): its slices use the stored graph of this run, joined in the database -- not advanced hunting' -f [string]$Plan.Grain)
        }
    }
    if ($Plan.Kind -eq 'rows') {
        if ($null -eq $script:RAGpsRun) { $script:RAGpsRun = @{ OtherPart = @{}; Said = $false } }
        $script:RAGpsRun.OtherPart[('{0}|{1}|{2}|{3}|{4}' -f $ReportName, $Plan.Count, $Plan.Index, $Plan.RowCount, $Plan.RowIndex)] = [long]$pr.OtherPart
        return [pscustomobject]@{ _SIDirectRows = @($rows) }
    }
    if ($Plan.Kind -eq 'count') { $script:RAGpsCountFromStage = $true; return [pscustomobject]@{ _SIDirectRows = @([pscustomobject]@{ Count = [long]@($rows).Count }) } }
    $hs = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    foreach ($r in @($rows)) {
        $t = (@($Plan.GroupColumns | ForEach-Object { ConvertTo-RAGpsKqlString (Get-RAGpsValue -Row $r -Name $_) }) -join '|~|').ToLowerInvariant()
        [void]$hs.Add((Get-RAGpsHex -Text $t))
    }
    return [pscustomobject]@{ _SIDirectRows = @($hs | ForEach-Object { [pscustomobject]@{ SIGroupHash = $_ } }) }
}

function Invoke-RAGraphStageSlicedCount {
    <#
        #1310 (SUP-2026-00674, live 2026-11-22): the WHOLE count of the Detailed attack-path report, counted in the report's
        own -Slices. The whole count built every path of the run's graph at once -- 7,120 s before the read and 7,039 s after
        it for 107,965 rows, where the report's 21 slices built the same rows in 588 s -- and wrote nothing in that time, so
        the run monitor took the working step for dead. The slices cut the graph on the device key (each device, and with it
        each of its rows, in exactly one slice), so the sum of the slices' counts IS the whole count: each slice is counted by
        exactly the code that builds it for the read. After each slice the report's own progress record is written again
        (#1274: the beat the producer passes on to the step, -OnSlice) and, at most every 3 minutes, one log line says how far
        the count is. -OnSlice { param($Done, $Total) } and -Log { param($Level, $Text) } are seams. Returns the count answer.
    #>
    param([Parameter(Mandatory)][hashtable]$Plan, [Parameter(Mandatory)][long]$Slices, $Link, $Peer, [scriptblock]$OnSlice, [scriptblock]$Log)
    if (-not $OnSlice) { $OnSlice = { param($d, $t) if ($null -ne $script:RACountBeat -and (Get-Command -Name Step-RAReportProgressBeat -ErrorAction SilentlyContinue)) { Step-RAReportProgressBeat -Beat $script:RACountBeat } } }
    if (-not $Log) { $Log = { param($l, $t) if (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) { Write-Info $t } } }
    # the CI lookups once for every slice (read through the engine's lookup cache, as each slice reads them)
    if ($null -eq $Link) { $Link = Get-RAGpsCiIndexOnce -Query $Plan.Body -Name '_ciLink' -Key '_ciKey' }
    if ($null -eq $Peer) { $Peer = Get-RAGpsCiIndexOnce -Query $Plan.Body -Name '_ciPeer' -Key '_peerKey' }
    # (log lines only: the progress record stays the report's own -- one record per execution, the producer reads it)
    $tk = $null
    if (Get-Command -Name New-RAProgressTicker -ErrorAction SilentlyContinue) {
        $tk = New-RAProgressTicker -Stream $null -What 'completeness: the source''s count (the run''s stored attack-path graph)' -Unit 'query slices counted' -Total $Slices -Log $Log
    }
    $total = 0L
    for ($i = 0L; $i -lt $Slices; $i++) {
        $p = $Plan.Clone(); $p.Count = $Slices; $p.Index = $i
        $a = Invoke-RAGraphStageAnswer -Plan $p -Link $Link -Peer $Peer
        $total += [long]@($a._SIDirectRows)[0].Count
        try { & $OnSlice ($i + 1) $Slices } catch { }
        if ($null -ne $tk) { $null = Step-SIStepProgressTicker -Ticker $tk -Done ($i + 1) }
    }
    # the count came from the run's stored graph: it does not change while the run reads it (Invoke-RAReadCount)
    $script:RAGpsCountFromStage = $true
    return [pscustomobject]@{ _SIDirectRows = @([pscustomobject]@{ Count = $total }) }
}
