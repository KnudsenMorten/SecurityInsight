#Requires -Version 7.0
<#
    Shared by SIv3-RaGraphStage*.Tests.ps1 (the attack-path reports from vulnerable devices to Azure, read once per run and
    joined in SQL -- engine\risk-analysis\_shared\RA-GraphPathStage.ps1). Dot-source it at the suite's script scope (BeforeAll):
      * the engine files the port uses, with the log functions stubbed (what they said is in $script:RAGsLog);
      * New-RAGsGraph: a synthetic Exposure Graph (nodes and edges as the two reads answer them) with the cases the query's
        semantics turn on -- label case, edges to nodes outside the node table, cycles, a vulnerable device that is a
        principal, a VM that is a device and an Azure target, the subscription / resource group labels, labels that are no
        target, more than ten secrets on a device, empty names;
      * New-RAGsHunt: advanced hunting as the reads see it -- counts and parts (the part filter read from the KQL), with a
        hook per part to throw (504, a defect) or change the answer;
      * Get-RAGsReference: an INDEPENDENT reading of the query's graph-match (no SQL, no code of the port): per device and
        target the (device edge, credential / identity) pairs, the principals' names and the role scopes;
      * New-RAGsDatabase: a real SQL Server database with the shipped schema, used as the engine is granted (read + write,
        no DDL), and a data seam that answers 'reader' / 'scalar' / 'nonquery' / 'session' like production's.
#>

$script:RAGsRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$script:RAGsLog = New-Object System.Collections.Generic.List[string]
function script:Write-Info  { param($m) $script:RAGsLog.Add('INFO ' + [string]$m) }
function script:Write-Warn2 { param($m) $script:RAGsLog.Add('WARN ' + [string]$m) }
function script:Write-Err2  { param($m) $script:RAGsLog.Add('ERR ' + [string]$m) }
function script:Write-Ok    { param($m) }
function script:Write-Diag  { param($m) }
function script:Invoke-SIArm { throw 'not used in these tests' }
$__ra = Join-Path $script:RAGsRoot 'engine\risk-analysis\_shared'
foreach ($__f in 'RA-ProfileAugment.ps1', 'RA-AutoBucketing.ps1', 'RA-BucketStore.ps1', 'RA-BucketFilters.ps1', 'RA-WeightedFactors.ps1', 'RA-ScopePreamble.ps1', 'RA-SqlStream.ps1', 'RA-GraphPathStage.ps1') { . (Join-Path $__ra $__f) }
foreach ($__f in 'engine\_shared\data-sql\SI-DataModel.ps1', 'engine\_shared\data-sql\SI-DataSql.ps1', 'engine\_shared\SI-Yaml.ps1') { . (Join-Path $script:RAGsRoot $__f) }
Remove-Variable -Name __ra, __f -ErrorAction SilentlyContinue

function script:Get-RAGsCatalogQuery {
    <# The report's query as the engine reads it from the locked catalog (the engine's own YAML reader). #>
    param([Parameter(Mandatory)][ValidateSet('Detailed', 'Summary')][string]$Grain)
    if ($null -eq $script:RAGsCatalog) { $script:RAGsCatalog = Get-Content -Raw -LiteralPath (Join-Path $script:RAGsRoot 'risk-analysis-detection\RiskAnalysis_Queries_Locked.yaml') | ConvertFrom-SIYaml }
    $n = "Attack_Paths_${Grain}_Device_with_high_severity_vulnerabilities_allows_lateral_movement_Azure"
    [string]($script:RAGsCatalog.Reports | Where-Object ReportName -eq $n).ReportQuery
}

function script:Get-RAGsRendered {
    <# The query as the engine sends one slice: the weights block generated (Build-WeightedFactorsKql), the slice filter
       (New-BucketFilterKql), optionally the excluded configuration ids, a row split and a count. #>
    param([Parameter(Mandatory)][string]$Query, $Weights, [long]$Count = 1, [long]$Index = 0, [string[]]$FinalIds = @(), [long]$RowCount = 1, [long]$RowIndex = 0, [switch]$AsCount, [string[]]$GroupKeys, [object[]]$CrossDomain = @())
    if ($null -eq $Weights) { $Weights = [pscustomobject]@{ Path = ''; Engine = 'endpoint'; Combine = 'product'; MaxMultiplier = 0.0; Fields = @() } }
    $m = [regex]::Match($Query, '(?s)//__WEIGHTED_FACTORS_BEGIN__.*?//__WEIGHTED_FACTORS_END__')
    $q = $Query.Replace($m.Value, ("//__WEIGHTED_FACTORS_BEGIN__`n" + (Build-WeightedFactorsKql -Config $Weights) + "`n//__WEIGHTED_FACTORS_END__"))
    if ($FinalIds.Count) { $q = Add-RAFinalScopeFilter -Query $q -Active @{ ExcludedConfigurationIds = @($FinalIds); Apply = $null } }
    $script:_CrossDomainBucketCoalesce = @($CrossDomain)
    $bf = New-BucketFilterKql -BucketCount $Count -BucketIndex $Index
    $b = [regex]::Match($q, '(?s)//__BUCKET_FILTER_BEGIN__.*?//__BUCKET_FILTER_END__')
    if ($Count -gt 1) { $q = $q.Replace($b.Value, "//__BUCKET_FILTER_BEGIN__`n$($bf.TrimEnd())`n//__BUCKET_FILTER_END__") }
    $script:_CrossDomainBucketCoalesce = @()
    if ($RowCount -gt 1) { $q = Add-RARowSplitFilter -Query $q -RowCount $RowCount -RowIndex $RowIndex }
    if ($AsCount) { $q = Get-RAReportCountKql -Query $q -GroupKeys $GroupKeys }
    $q
}

function script:Get-RAGsHash8 { param([string]$Text) [Convert]::ToInt64((Get-RAGpsHex -Text $Text).Substring(0, 8), 16) }

function script:New-RAGsGraph {
    <#
        A synthetic graph. Returns @{ Nodes (the S1 rows: K, NodeId, NodeName, NodeLabel, Fl, DeviceKey, RiskFactorSet, Cvss,
        Bh; plus _Cats / _V for the reference); Edges (the S2 rows: S, T, L, Lt; plus _S / _T / _L the ids and the label as
        written) }. -Devices vulnerable devices, -Seed the random seed.
    #>
    param([int]$Devices = 40, [int]$Seed = 11)
    $rnd = New-Object System.Random $Seed
    $nodes = New-Object System.Collections.Generic.List[object]
    $edges = New-Object System.Collections.Generic.List[object]
    $devLabels = @('contains', 'has credentials of', 'frequently logged in by', 'Contains', 'Frequently Logged In By')
    $addNode = {
        param([string]$Id, [string]$Name, [string]$Label, [string[]]$Cats, [bool]$Vuln = $false, $Cvss = $null, [string[]]$Rf = @())
        $l = [string]$Label
        $fl = 0
        if ($Cats -contains 'secret') { $fl += 1 }; if ($Cats -contains 'identity') { $fl += 2 }; if ($Cats -contains 'environmentAzure') { $fl += 4 }; if ($Cats -contains 'device') { $fl += 8 }
        if ($Vuln) { $fl += 16 }
        if ([string]::Equals($l, 'microsoft.storage/storageaccounts', 'OrdinalIgnoreCase')) { $fl += 32 }
        if (@('subscriptions', 'resourcegroups', 'microsoft.resources/subscriptions', 'microsoft.resources/resourcegroups') -contains $l.ToLowerInvariant()) { $fl += 64 }
        $ll = $l.ToLowerInvariant(); if ($ll.StartsWith('microsoft.') -and -not $ll.StartsWith('microsoft.resources/') -and -not $ll.StartsWith('microsoft.authorization/')) { $fl += 128 }
        $dk = ''; $bh = $null
        if ($Vuln) { $dk = ('mde-' + $Id).ToLowerInvariant(); $bh = Get-RAGsHash8 $dk }
        $nodes.Add([ordered]@{ K = (Get-RAGpsHex -Text $Id).Substring(0, 32); NodeId = $Id; NodeName = $Name; NodeLabel = $l; Fl = $fl; DeviceKey = $dk
                               RiskFactorSet = $(if ($Vuln) { [object[]]$Rf } else { $null }); Cvss = $Cvss; Bh = $bh; _Cats = $Cats; _V = $Vuln })
        if ($Vuln -and ($Cats -contains 'environmentAzure')) {
            # #401: the VM's other row (the Azure node table), which the vulnerable-device row wins over
            $nodes.Add([ordered]@{ K = (Get-RAGpsHex -Text $Id).Substring(0, 32); NodeId = $Id; NodeName = $Name; NodeLabel = $l; Fl = ($fl - 16); DeviceKey = ''; RiskFactorSet = $null; Cvss = $null; Bh = $null; _Cats = $Cats; _V = $false })
        }
    }
    $addEdge = {
        param([string]$S, [string]$T, [string]$Label)
        $low = $Label.ToLowerInvariant()
        $L = 3; if ($low -eq 'has role on') { $L = 1 } elseif ($low -in 'contains', 'has credentials of', 'frequently logged in by') { $L = 2 }
        $edges.Add([ordered]@{ S = (Get-RAGpsHex -Text $S).Substring(0, 32); T = (Get-RAGpsHex -Text $T).Substring(0, 32); L = $L; Lt = $(if ($L -eq 2) { $Label } else { '' }); _S = $S; _T = $T; _L = $Label })
    }
    # Azure: 3 subscriptions, 3 resource groups each, 4 resources each (VMs, storage, web, a role assignment, a deployment)
    $resLabels = @('Microsoft.Compute/virtualMachines', 'microsoft.storage/storageaccounts', 'microsoft.web/sites', 'microsoft.authorization/roleassignments', 'microsoft.resources/deployments', 'Microsoft.KeyVault/vaults')
    $rgs = New-Object System.Collections.Generic.List[string]; $res = New-Object System.Collections.Generic.List[string]
    for ($s = 0; $s -lt 3; $s++) {
        $sid = "sub-$s"; & $addNode $sid "Subscription $s" $(if ($s -eq 2) { 'microsoft.resources/subscriptions' } else { 'subscriptions' }) @('environmentAzure')
        for ($g = 0; $g -lt 3; $g++) {
            $gid = "rg-$s-$g"; $rgs.Add($gid); & $addNode $gid "rg$s$g" $(if ($g -eq 1) { 'ResourceGroups' } else { 'resourcegroups' }) @('environmentAzure'); & $addEdge $sid $gid 'contains'
            for ($r = 0; $r -lt 4; $r++) { $rid = "res-$s-$g-$r"; $res.Add($rid); & $addNode $rid "res$s$g$r" $resLabels[($s + $g + $r) % $resLabels.Count] @('environmentAzure'); & $addEdge $gid $rid 'contains' }
        }
    }
    # identities: users, groups (nested, with a cycle), service principals; one identity with an empty name
    for ($u = 0; $u -lt 30; $u++) { & $addNode "user-$u" $(if ($u -eq 7) { '' } else { "User $u" }) 'user' @('identity') }
    for ($g = 0; $g -lt 8; $g++) { & $addNode "grp-$g" "Group $g" 'group' @('identity') }
    for ($p = 0; $p -lt 6; $p++) { & $addNode "sp-$p" "App $p" 'serviceprincipal' @('identity') }
    for ($u = 0; $u -lt 30; $u++) { & $addEdge "user-$u" ("grp-{0}" -f ($u % 8)) $(if ($u % 5 -eq 0) { 'MEMBER OF' } else { 'member of' }) }
    for ($g = 0; $g -lt 7; $g++) { & $addEdge "grp-$g" ("grp-{0}" -f ($g + 1)) 'member of' }
    & $addEdge 'grp-7' 'grp-0' 'member of'                                        # a cycle
    & $addEdge 'user-3' 'sp-1' 'can authenticate as'
    & $addEdge 'sp-1' 'ghost-identity-1' 'can authenticate as'                   # an edge to a node outside the node table
    & $addEdge 'ghost-identity-1' 'rg-1-1' 'has role on'                         # ... which holds a role: a principal without a name
    # roles: groups / service principals on subscriptions, resource groups, resources
    & $addEdge 'grp-2' 'sub-0' 'has role on'; & $addEdge 'grp-5' 'rg-1-2' 'Has Role On'; & $addEdge 'sp-1' 'rg-2-0' 'has role on'
    & $addEdge 'grp-7' $res[5] 'has role on'; & $addEdge 'user-11' $res[17] 'has role on'; & $addEdge 'sp-4' 'sub-2' 'has role on'
    & $addEdge 'grp-3' 'ghost-scope-1' 'has role on'                             # a scope outside the node table
    & $addEdge 'ghost-scope-1' $res[3] 'contains'
    # secrets: app secrets, cookies, an unknown kind, each able to act as an identity
    $secLabels = @('azure-active-directory-app-secret', 'entra-userCookie', 'user-azure-cli-secret', 'some-new-secret-kind', 'azure-storage-connection-string')
    for ($k = 0; $k -lt 25; $k++) { & $addNode "sec-$k" "Secret $k" $secLabels[$k % $secLabels.Count] @('secret'); & $addEdge "sec-$k" ("sp-{0}" -f ($k % 6)) 'can authenticate as' }
    # devices: vulnerable (some also an Azure VM), not vulnerable; one vulnerable device holds a role itself
    for ($d = 0; $d -lt $Devices; $d++) {
        $vm = ($d % 9 -eq 0)
        $cats = @('device'); if ($vm) { $cats += 'environmentAzure' }
        $rf = @(); if ($d % 3 -eq 0) { $rf = @('internet_exposed', 'unsupported_os') } elseif ($d % 3 -eq 1) { $rf = @('internet_exposed') }
        & $addNode "dev-$d" $(if ($d -eq 5) { '' } else { "PC-$d" }) $(if ($vm) { 'microsoft.compute/virtualmachines' } else { 'device' }) $cats $true $(if ($d % 4 -eq 0) { $null } else { [double](5 + ($d % 5)) }) $rf
        $logons = 1 + $rnd.Next(3)
        for ($i = 0; $i -lt $logons; $i++) { & $addEdge "dev-$d" ("user-{0}" -f $rnd.Next(30)) $devLabels[$rnd.Next($devLabels.Count)] }
        if ($d % 4 -eq 1) { for ($i = 0; $i -lt 2; $i++) { & $addEdge "dev-$d" ("sec-{0}" -f $rnd.Next(25)) 'contains' } }
        if ($d -eq 2) { for ($i = 0; $i -lt 25; $i++) { & $addEdge "dev-$d" "sec-$i" 'contains' } }   # more than ten secrets on one device
        if ($d -eq 4) { & $addEdge "dev-$d" 'ghost-secret' 'contains' }                                 # a first hop outside the node table
    }
    & $addEdge 'user-1' 'dev-3' 'can authenticate as'                            # a vulnerable device as a principal ...
    & $addEdge 'dev-3' 'rg-0-1' 'has role on'                                    # ... with a role
    # devices that are not vulnerable are not in the node table the query reads (their edges are, as edges to unknown nodes)
    for ($d = 0; $d -lt 10; $d++) { & $addEdge "plain-$d" ("user-{0}" -f $d) 'frequently logged in by' }
    @{ Nodes = $nodes; Edges = $edges }
}

function script:New-RAGsHunt {
    <# Advanced hunting over -Graph as the two reads ask it: a count, or one part (the part filter's modulus and index read
       from the KQL; a row's part = its position modulo the part count -- the reads never depend on how parts are cut, only
       that they cover every row once). -OnPart { param($Step, $Mod, $Idx, $Call) } may throw, or return rows to answer
       instead. -CountDelta { param($Step, $Call) } adds to a count. Every call is recorded in $script:RAGsCalls. #>
    param([Parameter(Mandatory)][hashtable]$Graph, [scriptblock]$OnPart, [scriptblock]$CountDelta)
    $calls = New-Object System.Collections.Generic.List[string]
    $script:RAGsCalls = $calls
    $g = $Graph; $op = $OnPart; $cd = $CountDelta
    {
        param($Kql)
        $step = if ($Kql.TrimStart().StartsWith('ExposureGraphEdges')) { 'Edges' } else { 'Nodes' }
        $rows = if ($step -eq 'Edges') { $g.Edges } else { $g.Nodes }
        $calls.Add(('{0} {1}' -f $step, $(if ($Kql -match '\| count$') { 'count' } else { 'rows' })))
        if ($Kql -match '\| count$') {
            $n = [long]$rows.Count
            if ($cd) { $n += [long](& $cd $step $calls.Count) }
            return , @(@{ Count = $n })
        }
        $mod = 1L; $idx = 0L
        $m = [regex]::Match($Kql, '\) % (?<n>\d+)\) == (?<i>\d+)')
        if ($m.Success) { $mod = [long]$m.Groups['n'].Value; $idx = [long]$m.Groups['i'].Value }
        if ($op) { $alt = & $op $step $mod $idx $calls.Count; if ($null -ne $alt) { return , @($alt) } }
        $out = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $rows.Count; $i++) {
            if (($i % $mod) -ne $idx) { continue }
            $r = $rows[$i]; $h = @{}
            foreach ($k in $r.Keys) { if (-not $k.StartsWith('_')) { $h[$k] = $r[$k] } }
            $out.Add($h)
        }
        , $out.ToArray()
    }.GetNewClosure()
}

function script:Get-RAGsReference {
    <#
        THE QUERY'S graph-match, read independently (no SQL, no code of the port), over the graph AS ONE NODE TABLE: every
        edge of the six labels (an edge to a node outside the node table kept -- that node has no name, label or category);
        (Device)-[devEdge]->(CredOrIdent)-[bridge*0..3]->(Principal)-[role]->(RoleScope)-[inherit*0..2]->(AzureAsset) with
        the query's tests (=~ / in~ / startswith case-insensitive, == case-sensitive). Returns, keyed '<device id>|<target
        id>': @{ D; T; Pairs (set of "<device edge as written>|<credential id>"); Principals (set of names); Scopes (set of
        "<name>|<label>") }.
    #>
    param([Parameter(Mandatory)][hashtable]$Graph)
    $props = @{}
    foreach ($n in $Graph.Nodes) { if (-not $props.ContainsKey($n.NodeId) -or $n._V) { if (-not $props.ContainsKey($n.NodeId) -or -not $props[$n.NodeId]._V) { $props[$n.NodeId] = $n } } }
    $adj = @{}
    foreach ($e in $Graph.Edges) { if (-not $adj.ContainsKey($e._S)) { $adj[$e._S] = New-Object System.Collections.Generic.List[object] }; $adj[$e._S].Add($e) }
    $reach = {
        param([string]$From, [int]$Max)
        $all = New-Object 'System.Collections.Generic.HashSet[string]'; [void]$all.Add($From)
        $front = @($From)
        for ($k = 1; $k -le $Max; $k++) {
            $next = New-Object 'System.Collections.Generic.HashSet[string]'
            foreach ($x in $front) { if ($adj.ContainsKey($x)) { foreach ($e in $adj[$x]) { [void]$next.Add($e._T) } } }
            foreach ($x in $next) { [void]$all.Add($x) }
            $front = @($next)
        }
        , @($all)
    }
    $ci = [System.StringComparison]::OrdinalIgnoreCase
    $out = @{}
    foreach ($d in @($props.Values | Where-Object { $_._V })) {
        if (-not $adj.ContainsKey($d.NodeId)) { continue }
        foreach ($e1 in $adj[$d.NodeId]) {
            if (@('contains', 'has credentials of', 'frequently logged in by') -notcontains $e1._L.ToLowerInvariant()) { continue }
            $c = $props[$e1._T]
            if ($null -eq $c -or -not (($c._Cats -contains 'secret') -or ($c._Cats -contains 'identity'))) { continue }
            foreach ($prinId in (& $reach $c.NodeId 3)) {
                if (-not $adj.ContainsKey($prinId)) { continue }
                foreach ($er in $adj[$prinId]) {
                    if (-not [string]::Equals($er._L, 'has role on', $ci)) { continue }
                    $sid = $er._T; $s = $props[$sid]
                    foreach ($tid in (& $reach $sid 2)) {
                        $t = $props[$tid]
                        if ($null -eq $t -or $t._Cats -notcontains 'environmentAzure') { continue }
                        $tl = [string]$t.NodeLabel; $sl = $(if ($s) { [string]$s.NodeLabel } else { '' })
                        $ok = [string]::Equals($tl, 'microsoft.storage/storageaccounts', $ci) -or (
                              (@('subscriptions', 'resourcegroups', 'microsoft.resources/subscriptions', 'microsoft.resources/resourcegroups') -contains $sl.ToLowerInvariant()) -and
                              $tl.StartsWith('microsoft.', $ci) -and -not $tl.StartsWith('microsoft.resources/', $ci) -and -not $tl.StartsWith('microsoft.authorization/', $ci))
                        if (-not $ok) { continue }
                        $key = $d.NodeId + '|' + $tid
                        if (-not $out.ContainsKey($key)) { $out[$key] = @{ D = $d; T = $t; Pairs = (New-Object 'System.Collections.Generic.HashSet[string]'); Principals = (New-Object 'System.Collections.Generic.HashSet[string]'); Scopes = (New-Object 'System.Collections.Generic.HashSet[string]') } }
                        [void]$out[$key].Pairs.Add($e1._L + '|' + $c.NodeId)
                        $p = $props[$prinId]; [void]$out[$key].Principals.Add($(if ($p) { [string]$p.NodeName } else { '' }))
                        [void]$out[$key].Scopes.Add(($(if ($s) { [string]$s.NodeName } else { '' })) + '|' + $sl)
                    }
                }
            }
        }
    }
    $out
}

function script:New-RAGsDatabase {
    <# A real SQL Server database with the shipped data schema, the engine's grant (read + write, no DDL: EXECUTE AS a user of
       db_datareader / db_datawriter), and a data seam that answers like production's (a 'session' runs its batches on one
       connection). Returns @{ Db; Seam; Conn; Scalar }. Remove it with Remove-RAGsDatabase. #>
    param([string]$Prefix = 'si_test_gps_')
    $db = $Prefix + [guid]::NewGuid().ToString('N').Substring(0, 8)
    $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
    $m.Open(); try { $c = $m.CreateCommand(); $c.CommandText = "CREATE DATABASE [$db]; ALTER DATABASE [$db] SET RECOVERY SIMPLE;"; $c.CommandTimeout = 300; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
    $conn = New-Object System.Data.SqlClient.SqlConnection ("Server=$($env:SI_TEST_LOCALSQL);Database=$db;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30;Pooling=false")
    $conn.Open()
    foreach ($f in 'sql\si-data-schema.sql', 'sql\si-identity-schema.sql') { $c = $conn.CreateCommand(); $c.CommandTimeout = 600; $c.CommandText = [IO.File]::ReadAllText((Join-Path $script:RAGsRoot $f)); [void]$c.ExecuteNonQuery() }
    $c = $conn.CreateCommand(); $c.CommandText = 'CREATE USER si_engine WITHOUT LOGIN; ALTER ROLE db_datareader ADD MEMBER si_engine; ALTER ROLE db_datawriter ADD MEMBER si_engine;'; [void]$c.ExecuteNonQuery()
    $c = $conn.CreateCommand(); $c.CommandText = "EXECUTE AS USER = N'si_engine';"; [void]$c.ExecuteNonQuery()
    $cn = $conn
    $seam = {
        param($Sql, $Params, $Mode, $OnRow)
        $exec = {
            param([string]$Text, $P, [string]$M)
            $c = $cn.CreateCommand(); $c.CommandText = $Text; $c.CommandTimeout = 0
            if ($P) { foreach ($k in $P.Keys) { $v = $P[$k]; [void]$c.Parameters.AddWithValue('@' + $k, $(if ($null -eq $v) { [System.DBNull]::Value } else { $v })) } }
            switch ($M) {
                { $_ -in 'reader', 'rows' } {
                    $rd = $c.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                    try { while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add($h) } } finally { $rd.Close() }
                    , $out.ToArray()
                }
                'scalar' { $v = $c.ExecuteScalar(); if ($v -is [System.DBNull]) { $null } else { $v } }
                default { [void]$c.ExecuteNonQuery() }
            }
        }
        if ($Mode -eq 'session') { $run = { param([string]$StepSql, [string]$StepMode) & $exec $StepSql $null $StepMode }; return (& $OnRow $run) }
        & $exec $Sql $Params $Mode
    }.GetNewClosure()
    $seam | Add-Member -NotePropertyName SISqlSession -NotePropertyValue $true
    $scalar = { param([string]$Sql) $c = $cn.CreateCommand(); $c.CommandText = $Sql; $c.CommandTimeout = 0; $v = $c.ExecuteScalar(); if ($v -is [System.DBNull]) { $null } else { $v } }.GetNewClosure()
    @{ Db = $db; Seam = $seam; Conn = $conn; Scalar = $scalar }
}

function script:Remove-RAGsDatabase {
    param($Database)
    if ($null -eq $Database) { return }
    try { $Database.Conn.Dispose() } catch { }
    [System.Data.SqlClient.SqlConnection]::ClearAllPools()
    $m = New-Object System.Data.SqlClient.SqlConnection "Server=$($env:SI_TEST_LOCALSQL);Database=master;$($env:SI_TEST_SQL_AUTH);Connection Timeout=30"
    $m.Open(); try { $c = $m.CreateCommand(); $c.CommandTimeout = 300; $c.CommandText = "ALTER DATABASE [$($Database.Db)] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [$($Database.Db)]"; [void]$c.ExecuteNonQuery() } finally { $m.Dispose() }
}

function script:Reset-RAGsState {
    $script:RAGpsSet = $null; $script:RAGpsSetFailed = $null; $script:RAGpsWorker = $false; $script:RAGpsRun = $null; $script:RAGpsShapeSaid = @{}
    $script:RAGsLog.Clear()
}

function script:Get-RAGsSlicePaths {
    <# The port's _Paths rows of every slice of -Count, from the run's graph in SQL. #>
    param([Parameter(Mandatory)]$Stream, [Parameter(Mandatory)][int]$RunNo, [long]$Count = 1, [ValidateSet('Detailed', 'Summary')][string]$Grain = 'Detailed')
    $all = New-Object System.Collections.Generic.List[object]; $other = 0L
    for ($i = 0L; $i -lt $Count; $i++) {
        $data = Get-RAGpsSliceData -Stream $Stream -RunNo $RunNo -Count $Count -Index $i -Grain $Grain
        $pr = ConvertTo-RAGpsPathRows -Data $data -Grain $Grain -Count $Count -Index $i
        foreach ($r in $pr.Rows) { $r['_Slice'] = $i; $r['_Data'] = $data; $all.Add($r) }
        $other += [long]$pr.OtherPart
    }
    @{ Rows = $all; OtherPart = $other }
}

# ------------------------------------------------------------------------------------------------------------------
#  #1275 (rest): THE BASE beside this code -- the port as released before the sets moved into SQL
# ------------------------------------------------------------------------------------------------------------------
# tests\fixtures\ra-graph-stage\before\RA-GraphPathStage.ps1 = engine\risk-analysis\_shared\RA-GraphPathStage.ps1 at ad4523a45
# (si-v3-rel/3.1.56), checked by its git blob id (line ends as git stores them) -- so the base is the released text, not a copy
# that drifted.
$script:RAGsBaseBlob = '48f7c77bbcf053f902cc69fcc235db58a5d2d50f'

function script:Get-RAGsGitBlobId {
    <# The git blob id (SHA-1 of "blob <length>\0" + the bytes, line ends as LF) of a file. #>
    param([Parameter(Mandatory)][string]$Path)
    $b = [IO.File]::ReadAllBytes($Path)
    $t = [Text.Encoding]::UTF8.GetString($b).Replace("`r`n", "`n")
    $body = [Text.Encoding]::UTF8.GetBytes($t)   # a byte-order mark stays (it is read as U+FEFF and written back)
    $head = [Text.Encoding]::ASCII.GetBytes(('blob {0}' -f $body.Length) + [char]0)
    $sha = [Security.Cryptography.SHA1]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash([byte[]]($head + $body))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}

function script:Import-RAGsBase {
    <# The base port as a module of its own (nothing exported: it never replaces this code's functions). Call into it with
       & $module { ... }. Throws when the file is not the released text. #>
    $path = Join-Path $script:RAGsRoot 'tests\fixtures\ra-graph-stage\before\RA-GraphPathStage.ps1'
    $id = Get-RAGsGitBlobId -Path $path
    if ($id -ne $script:RAGsBaseBlob) { throw "the base port is not the released text (blob $id, expected $($script:RAGsBaseBlob))" }
    # (#Requires is for a script file, not a script block: that one line is left out)
    $text = ([regex]::Replace([IO.File]::ReadAllText($path), '(?m)^#Requires[^\r\n]*', '')) + "`nExport-ModuleMember -Function @()`n"
    New-Module -Name ('RAGsBase' + [guid]::NewGuid().ToString('N').Substring(0, 6)) -ScriptBlock ([scriptblock]::Create($text))
}

function script:ConvertTo-RAGsValueText {
    <# A value as text that keeps its type and every character (length-prefixed): two values are the same text only when
       they are the same value of the same type. #>
    param($Value)
    if ($null -eq $Value) { return 'n' }
    if ($Value -is [System.DBNull]) { return 'N' }
    if ($Value -is [string]) { return ('s{0}:{1}' -f $Value.Length, $Value) }
    if ($Value -is [double]) { return ('d' + $Value.ToString('R', [Globalization.CultureInfo]::InvariantCulture)) }
    if ($Value -is [System.Collections.IDictionary]) {
        $sb = New-Object System.Text.StringBuilder; [void]$sb.Append('{')
        foreach ($k in $Value.Keys) { [void]$sb.Append((ConvertTo-RAGsValueText ([string]$k))).Append('=').Append((ConvertTo-RAGsValueText $Value[$k])).Append(';') }
        return $sb.Append('}').ToString()
    }
    if ($Value -is [System.Array]) {
        $sb = New-Object System.Text.StringBuilder; [void]$sb.Append($Value.GetType().Name).Append('[')
        foreach ($x in $Value) { [void]$sb.Append((ConvertTo-RAGsValueText $x)).Append(',') }
        return $sb.Append(']').ToString()
    }
    if ($Value -is [System.IFormattable]) { return ($Value.GetType().Name + ':' + $Value.ToString($null, [Globalization.CultureInfo]::InvariantCulture)) }
    return ($Value.GetType().FullName + ':' + [string]$Value)
}

function script:ConvertTo-RAGsRowText {
    <# One row (an object or a dictionary) as text: every column in its order, name and typed value. #>
    param($Row)
    if ($null -eq $Row) { return 'null-row' }
    $sb = New-Object System.Text.StringBuilder
    if ($Row -is [System.Collections.IDictionary]) { foreach ($k in $Row.Keys) { if ([string]$k -in '_Slice', '_Data') { continue }; [void]$sb.Append((ConvertTo-RAGsValueText ([string]$k))).Append('=').Append((ConvertTo-RAGsValueText $Row[$k])).Append('|') } }
    else { foreach ($p in $Row.PSObject.Properties) { [void]$sb.Append((ConvertTo-RAGsValueText $p.Name)).Append('=').Append((ConvertTo-RAGsValueText $p.Value)).Append('|') } }
    $sb.ToString()
}

function script:Get-RAGsRowsHash {
    <# @{ Ordered (SHA-256 over the rows in their order: ties included); Multiset (SHA-256 over the rows' own hashes,
       sorted: the same rows in any order); Count }. #>
    param([AllowEmptyCollection()][object[]]$Rows = @())
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hs = New-Object System.Collections.Generic.List[string]
        $all = New-Object System.Text.StringBuilder
        foreach ($r in @($Rows)) {
            $t = ConvertTo-RAGsRowText $r
            $h = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t))) -replace '-', ''
            $hs.Add($h); [void]$all.Append($h).Append("`n")
        }
        $ord = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($all.ToString()))) -replace '-', ''
        $arr = $hs.ToArray(); [Array]::Sort($arr, [StringComparer]::Ordinal)
        $mul = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes(($arr -join "`n")))) -replace '-', ''
        @{ Ordered = $ord; Multiset = $mul; Count = $hs.Count }
    } finally { $sha.Dispose() }
}

function script:Compare-RAGsRows {
    <# The base's rows against this code's: ordered (ties included) and multiset SHA-256. A difference is added to -Diff
       and the first row that differs is printed on both sides (RAGS-SETS DIFFROW), so a red run says what differs. #>
    param([string]$Tag, [AllowEmptyCollection()][object[]]$Base = @(), [AllowEmptyCollection()][object[]]$New = @(), [System.Collections.Generic.List[string]]$Diff)
    $hb = Get-RAGsRowsHash -Rows $Base; $hn = Get-RAGsRowsHash -Rows $New
    if ($hb.Multiset -eq $hn.Multiset -and $hb.Ordered -eq $hn.Ordered) { return }
    $Diff.Add(('{0}: rows base {1} / new {2}, multiset {3}, ordered {4}' -f $Tag, $hb.Count, $hn.Count, $(if ($hb.Multiset -eq $hn.Multiset) { 'same' } else { 'DIFFERENT' }), $(if ($hb.Ordered -eq $hn.Ordered) { 'same' } else { 'DIFFERENT' })))
    $bt = @($Base | ForEach-Object { ConvertTo-RAGsRowText $_ }); $nt = @($New | ForEach-Object { ConvertTo-RAGsRowText $_ })
    if ($hb.Multiset -ne $hn.Multiset) {
        $bs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal); foreach ($t in $nt) { [void]$bs.Add($t) }
        $onlyB = @($bt | Where-Object { -not $bs.Contains($_) })
        $ns = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal); foreach ($t in $bt) { [void]$ns.Add($t) }
        $onlyN = @($nt | Where-Object { -not $ns.Contains($_) })
        Write-Host ('RAGS-SETS DIFFROW {0} only base ({1}): {2}' -f $Tag, $onlyB.Count, $(if ($onlyB.Count) { $onlyB[0] } else { '' }))
        Write-Host ('RAGS-SETS DIFFROW {0} only new ({1}): {2}' -f $Tag, $onlyN.Count, $(if ($onlyN.Count) { $onlyN[0] } else { '' }))
    } else {
        for ($i = 0; $i -lt $bt.Count; $i++) { if ($bt[$i] -cne $nt[$i]) { Write-Host ('RAGS-SETS DIFFROW {0} first other position {1}: base {2} || new {3}' -f $Tag, $i, $bt[$i], $nt[$i]); break } }
        $seq = { param($rows) (@($rows | Select-Object -First 16 | ForEach-Object { $o = $_; $q = { param($n) if ($o -is [System.Collections.IDictionary]) { $o[$n] } else { $o.$n } }; ('{0}>{1}#{2}' -f (& $q 'EntryPointDevice'), (& $q 'TargetAzureAsset'), (& $q 'AssetId')) }) -join ' , ') }
        Write-Host ('RAGS-SETS DIFFORDER {0} base: {1}' -f $Tag, (& $seq $Base))
        Write-Host ('RAGS-SETS DIFFORDER {0} new : {1}' -f $Tag, (& $seq $New))
    }
}

function script:Add-RAGsAdversarial {
    <# #1275 (rest): the cases where SQL and .NET compare text differently, added to a New-RAGsGraph graph: names that differ
       only by a trailing space or by case, a separator / control character, characters outside the basic plane (their
       ordinal order is not their code-point order) placed at the ten-credential cut, labels that differ only by a trailing
       space or by case (a known secret kind spelt another way), two devices and two targets of the same name (ties in the
       report's sort), a device with two device rows. #>
    param([Parameter(Mandatory)][hashtable]$Graph)
    $n = $Graph.Nodes; $e = $Graph.Edges
    $key = { param([string]$Id) (Get-RAGpsHex -Text $Id).Substring(0, 32) }
    $node = {
        param([string]$Id, [string]$Name, [string]$Label, [int]$Fl, [bool]$Vuln = $false, $Cvss = $null)
        $dk = ''; $bh = $null; if ($Vuln) { $dk = ('mde-' + $Id).ToLowerInvariant(); $bh = Get-RAGsHash8 $dk }
        $cats = @(); if ($Fl -band 1) { $cats += 'secret' }; if ($Fl -band 2) { $cats += 'identity' }; if ($Fl -band 4) { $cats += 'environmentAzure' }; if ($Fl -band 8) { $cats += 'device' }
        $n.Add([ordered]@{ K = (& $key $Id); NodeId = $Id; NodeName = $Name; NodeLabel = $Label; Fl = $Fl; DeviceKey = $dk; RiskFactorSet = $(if ($Vuln) { [object[]]@('internet_exposed') } else { $null }); Cvss = $Cvss; Bh = $bh; _Cats = $cats; _V = $Vuln })
    }
    $edge = {
        param([string]$S, [string]$T, [string]$Label)
        $low = $Label.ToLowerInvariant(); $L = 3; if ($low -eq 'has role on') { $L = 1 } elseif ($low -in 'contains', 'has credentials of', 'frequently logged in by') { $L = 2 }
        $e.Add([ordered]@{ S = (& $key $S); T = (& $key $T); L = $L; Lt = $(if ($L -eq 2) { $Label } else { '' }); _S = $S; _T = $T; _L = $Label })
    }
    # a target pair of the same name and a scope pair of the same name (ties), storage and not
    & $node 'adv-sub' 'Adv sub' 'subscriptions' 68
    & $node 'adv-rg-a' 'Adv RG' 'resourcegroups' 68; & $node 'adv-rg-b' 'Adv RG' 'resourcegroups ' 4
    & $edge 'adv-sub' 'adv-rg-a' 'contains'; & $edge 'adv-sub' 'adv-rg-b' 'contains'
    & $node 'adv-st-1' 'dup-store' 'microsoft.storage/storageaccounts' 164; & $node 'adv-st-2' 'dup-store' 'Microsoft.Storage/storageAccounts' 164
    & $node 'adv-vm-1' 'dup-vm' 'microsoft.compute/virtualmachines' 132; & $node 'adv-vm-2' 'dup-vm' 'microsoft.compute/virtualmachines' 132
    foreach ($t in 'adv-st-1', 'adv-st-2', 'adv-vm-1', 'adv-vm-2') { & $edge 'adv-rg-a' $t 'contains'; & $edge 'adv-rg-b' $t 'contains' }
    # identities: names that differ only by a trailing space or by case, a label with a trailing space
    & $node 'adv-u1' 'User X' 'user' 2; & $node 'adv-u2' 'User X ' 'user' 2; & $node 'adv-u3' 'user x' 'user ' 2; & $node 'adv-u4' "Odd`u{1f}name|with,sep" 'User' 2
    & $node 'adv-g' 'Adv group' 'group' 2
    foreach ($u in 'adv-u1', 'adv-u2', 'adv-u3', 'adv-u4') { & $edge $u 'adv-g' 'member of' }
    & $edge 'adv-g' 'adv-rg-a' 'has role on'; & $edge 'adv-u3' 'adv-rg-b' 'has role on'; & $edge 'adv-u4' 'adv-sub' 'has role on'
    # secrets: twelve names around the ten-credential cut (ordinal: a1..a9, then U+1D49C (a surrogate pair), U+E000, U+FF21)
    $names = @(1..9 | ForEach-Object { "a$_" }) + @("`u{1D49C} secret", "`u{E000} private", "`u{FF21} wide", 'Secret A', 'Secret A ', 'secret a')
    $labels = @('entra-userCookie', 'entra-userCookie ', 'Entra-userCookie', 'openai-api-key', 'azure-storage-shared-access-signature', 'something-else')
    for ($k = 0; $k -lt $names.Count; $k++) { & $node "adv-sec-$k" $names[$k] $labels[$k % $labels.Count] 1; & $edge "adv-sec-$k" 'adv-g' 'can authenticate as' }
    # devices: two of the same name, one with two device rows; device edges in every spelling
    & $node 'adv-dev-1' 'PC-dup' 'device' 24 $true 9.1; & $node 'adv-dev-2' 'PC-dup' 'device' 24 $true 7.0; & $node 'adv-dev-3' 'PC-adv ' 'device' 24 $true $null
    $n.Add([ordered]@{ K = (& $key 'adv-dev-3'); NodeId = 'adv-dev-3'; NodeName = 'PC-adv '; NodeLabel = 'device'; Fl = 24; DeviceKey = 'mde-adv-dev-3'; RiskFactorSet = [object[]]@('unsupported_os', 'internet_exposed'); Cvss = $null; Bh = (Get-RAGsHash8 'mde-adv-dev-3'); _Cats = @('device'); _V = $true })
    for ($k = 0; $k -lt $names.Count; $k++) { & $edge 'adv-dev-1' "adv-sec-$k" $(if ($k % 2) { 'contains' } else { 'CONTAINS' }) }
    & $edge 'adv-dev-2' 'adv-u1' 'frequently logged in by'; & $edge 'adv-dev-2' 'adv-u2' 'Frequently Logged In By'; & $edge 'adv-dev-2' 'adv-u3' 'has credentials of'; & $edge 'adv-dev-2' 'adv-sec-11' 'Contains'
    & $edge 'adv-dev-3' 'adv-u4' 'HAS CREDENTIALS OF'; & $edge 'adv-dev-3' 'adv-sec-10' 'contains'; & $edge 'adv-dev-3' 'adv-sec-1' 'contains'
    $Graph
}
