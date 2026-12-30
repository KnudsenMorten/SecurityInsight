# TEST-NEEDS: database
#Requires -Version 7.0
<#
    THE ATTACK-PATH SETS BUILT IN SQL (REQUIREMENTS #1275 rest, engine\risk-analysis\_shared\RA-GraphPathStage.ps1): the base
    (the port as released in 3.1.56, tests\fixtures\ra-graph-stage\before\RA-GraphPathStage.ps1, checked by its git blob id)
    and this code, on the SAME graph in the SAME database, row for row:
      * every seed (four synthetic graphs, one of them with the cases where SQL and .NET compare text differently: names and
        labels that differ only by a trailing space or by case, separators and control characters, characters outside the
        basic plane at the ten-credential cut, ties of device and target names, a device with two device rows), at 1, 3 and
        8 slices, Detailed with the CI lookups (two CI rows for one device, one out of scope, two target CI rows for one
        target), with no weights and with two weight plans, with excluded configuration ids; Summary;
      * the path rows (ordered and as a multiset), the report rows (ordered = ties included, and as a multiset): SHA-256 of
        every column's name, type and value;
      * the answers the report loop reads: the rows, a slice's count, the Summary's group count, a row split.
    A difference anywhere fails. Prints RAGS-SETS lines: the rows compared and both sides' time.
    WIRING: the slice reads its rows from the SQL statement that builds the sets; no set is built row by row any more; the
    CI lookups are indexed once per process.
#>

if (-not $env:SI_TEST_LOCALSQL -and $env:TEST_SQL_SERVER) { . ([IO.Path]::Combine($PSScriptRoot, '_SITestSql.ps1')); $null = Initialize-SITestSqlEnv }
BeforeDiscovery {
    $script:HasSql = $false
    try { $script:HasSql = [bool]$env:SI_TEST_LOCALSQL -and $null -ne ('System.Data.SqlClient.SqlConnection' -as [type]) } catch { $script:HasSql = $false }
}

BeforeAll {
    . (Join-Path $PSScriptRoot '_RaGraphStageTest.ps1')
    $script:Src = [IO.File]::ReadAllText((Join-Path $script:RAGsRoot 'engine\risk-analysis\_shared\RA-GraphPathStage.ps1'))
    function script:Get-RAGsFunctionText([string]$Name) {
        $ast = [System.Management.Automation.Language.Parser]::ParseInput($script:Src, [ref]$null, [ref]$null)
        $f = $ast.Find({ param($x) $x -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $Name }, $true)
        if ($null -eq $f) { return '' }
        $f.Extent.Text
    }
    function script:New-RAGsCiFor {
        <# The CI lookups of a graph: one CI row per vulnerable device (two for every fifth, one out of scope for every
           seventh, a missing CI for every eleventh), one target CI row per Azure node (two for every sixth). #>
        param([Parameter(Mandatory)][hashtable]$Graph)
        $link = New-Object System.Collections.Generic.List[object]; $peer = New-Object System.Collections.Generic.List[object]
        $i = 0
        foreach ($nd in @($Graph.Nodes | Where-Object { $_._V })) {
            $i++
            if ($i % 11 -eq 0) { continue }
            $dk = [string]$nd.DeviceKey
            # a CI column holding a dynamic array (empty, one element): plain statements, never $(...) (it would unroll it)
            $cls = 'device'; if ($i % 3 -eq 0) { $cls = '' }; if ($i % 6 -eq 1) { $cls = [object[]]@() } elseif ($i % 6 -eq 2) { $cls = [object[]]@('device') }
            $link.Add([pscustomobject]@{ _ciKey = $dk; si_ci_id = $(if ($i % 4 -eq 0) { '' } else { "CI-$i" }); si_class = $cls; si_asset_name = $(if ($i % 5 -eq 0) { '' } else { "Asset $i" })
                                         si_tier = [string]($i % 4); si_cmdb_id = "C$i"; si_cmdb_name = "Cmdb $i"; si_cmdb_criticality = @('High', 'medium', '', 'HIGH')[$i % 4]; si_cmdb_data_sensitivity = @('Confidential', '')[$i % 2]
                                         si_rf_p = $(if ($i % 2) { '["internet_exposed","b_rf"]' } else { '[]' }); si_rf_names_ = $(if ($i % 2) { '["InternetExposed","B rf"]' } else { $null }); si_in_scope_ = $(if ($i % 7 -eq 0) { 'false' } elseif ($i % 3 -eq 0) { $null } else { 'true' }) })
            if ($i % 5 -eq 0) { $link.Add([pscustomobject]@{ _ciKey = $dk; si_ci_id = "CI-$i-b"; si_class = 'device'; si_asset_name = "Asset $i b"; si_tier = '0'; si_cmdb_id = ''; si_cmdb_name = ''; si_cmdb_criticality = 'Low'; si_cmdb_data_sensitivity = ''; si_rf_p = '["x"]'; si_rf_names_ = '["X"]'; si_in_scope_ = 'true' }) }
        }
        $j = 0
        foreach ($nd in @($Graph.Nodes | Where-Object { ($_._Cats -contains 'environmentAzure') -and -not $_._V })) {
            $j++
            $pk = ([string]$nd.NodeId).ToLowerInvariant()
            # reviewer A 2026-11-28: lookup columns that hold a dynamic ARRAY (empty, one element) -- read as their JSON on every path
            $tier = $(if ($j % 3 -eq 0) { $null } else { [string]($j % 4) }); if ($j % 10 -eq 1) { $tier = [object[]]@() } elseif ($j % 10 -eq 2) { $tier = [object[]]@('0') }
            $crit = @('High', 'Low', '')[$j % 3]; if ($j % 10 -eq 3) { $crit = [object[]]@() } elseif ($j % 10 -eq 4) { $crit = [object[]]@('High') }
            $peer.Add([pscustomobject]@{ _peerKey = $pk; peer_tier = $tier; peer_cmdb_id = "T$j"; peer_cmdb_name = "Target $j"; peer_cmdb_criticality = $crit; peer_cmdb_data_sensitivity = @('Secret', '')[$j % 2] })
            if ($j % 6 -eq 0) { $peer.Add([pscustomobject]@{ _peerKey = $pk; peer_tier = '1'; peer_cmdb_id = "T$j-b"; peer_cmdb_name = "Target $j b"; peer_cmdb_criticality = 'HIGH'; peer_cmdb_data_sensitivity = '' }) }
        }
        $lc = @('_ciKey', 'si_ci_id', 'si_class', 'si_asset_name', 'si_tier', 'si_cmdb_id', 'si_cmdb_name', 'si_cmdb_criticality', 'si_cmdb_data_sensitivity', 'si_rf_p', 'si_rf_names_', 'si_in_scope_')
        $pc = @('_peerKey', 'peer_tier', 'peer_cmdb_id', 'peer_cmdb_name', 'peer_cmdb_criticality', 'peer_cmdb_data_sensitivity')
        @{ LinkRows = $link.ToArray(); LinkCols = $lc; PeerRows = $peer.ToArray(); PeerCols = $pc }
    }
    $script:Weights = @(
        $null,
        [pscustomobject]@{ Combine = 'product'; MaxMultiplier = 0.0; Fields = @(
            [pscustomobject]@{ field = 'cmdbCriticality'; valueMap = [pscustomobject]@{ High = 150; medium = 110 }; default = 100 },
            [pscustomobject]@{ field = 'AssetType'; valueMap = [pscustomobject]@{ endpoint = 120 }; default = '' },
            [pscustomobject]@{ field = 'Target_Tier'; valueMap = [pscustomobject]@{ '0' = 200; '1' = 130 }; default = 100 },
            [pscustomobject]@{ field = 'NoSuchColumn'; valueMap = [pscustomobject]@{ x = 90 }; default = 85 }) },
        [pscustomobject]@{ Combine = 'max'; MaxMultiplier = 180.0; Fields = @(
            [pscustomobject]@{ field = 'si_class'; valueMap = [pscustomobject]@{ device = 140 }; default = 100 },
            [pscustomobject]@{ field = 'cmdbDataSensitivity'; valueMap = [pscustomobject]@{ secret = 190 }; default = 95 }) }
    )
}

Describe 'the base is the released port' {
    It 'the pinned base is exactly the released file (git blob id) and loads beside this code without replacing it' {
        Get-RAGsGitBlobId -Path (Join-Path $script:RAGsRoot 'tests\fixtures\ra-graph-stage\before\RA-GraphPathStage.ps1') | Should -Be $script:RAGsBaseBlob
        $m = Import-RAGsBase
        (& $m { (Get-Command ConvertTo-RAGpsPathRows).ScriptBlock.ToString() }) | Should -Match 'Get-RAGpsSortedSet'
        (Get-Command ConvertTo-RAGpsPathRows).ScriptBlock.ToString() | Should -Not -Match 'Get-RAGpsSortedSet'
    }
}

Describe 'wiring: the sets are built in SQL' {
    It 'the slice reads finished rows from the statement that builds the sets; no set is built row by row any more' {
        $sql = Get-RAGpsSliceSql -RunNo 1 -Count 8 -Index 3
        foreach ($k in 'Build', 'Classes', 'Paths', 'PathsSummary', 'Enrich', 'Done') { $sql.ContainsKey($k) | Should -BeTrue }
        $sql.ContainsKey('Nodes') | Should -BeFalse
        $sql.Paths | Should -Match 'STRING_AGG'
        $sql.Paths | Should -Match ([regex]::Escape('FROM (SELECT DISTINCT D, T, I, B FROM #pc)'))
        $sql.Paths | Should -Match ([regex]::Escape('pn.Bh % 8 <> 3'))
        $f = Get-RAGsFunctionText 'ConvertTo-RAGpsPathRows'
        $f | Should -Match 'ConvertFrom-RAGpsSetText'
        foreach ($old in 'Get-RAGpsSortedSet', 'ForEach-Object', 'Get-RAGpsEntryVector', "Split([char]31)", "Split(',')") { $f | Should -Not -Match ([regex]::Escape($old)) }
        $d = Get-RAGsFunctionText 'Get-RAGpsSliceData'
        $d | Should -Match ([regex]::Escape('Get-RAGpsClassApplySql'))
        $d | Should -Match ([regex]::Escape('$q.PathsSummary'))
        $t = Get-RAGsFunctionText 'ConvertTo-RAGpsDetailedRows'
        $t | Should -Match ([regex]::Escape('Get-RAGpsWeightPlan'))
        $t | Should -Not -Match 'ForEach-Object'
    }
    It 'the CI lookups are indexed once per process (Get-RAGpsCiIndexOnce), for the slices and for the whole count' {
        $a = Get-RAGsFunctionText 'Invoke-RAGraphStageAnswer'
        $a | Should -Match ([regex]::Escape("Get-RAGpsCiIndexOnce -Query `$Plan.Body -Name '_ciLink' -Key '_ciKey'"))
        $a | Should -Match ([regex]::Escape("Get-RAGpsCiIndexOnce -Query `$Plan.Body -Name '_ciPeer' -Key '_peerKey'"))
        $a | Should -Match ([regex]::Escape('-Grain $Plan.Grain'))
        $a | Should -Not -Match 'New-RAGpsCiIndex'
        $c = Get-RAGsFunctionText 'Invoke-RAGraphStageSlicedCount'
        $c | Should -Match 'Get-RAGpsCiIndexOnce'
        $c | Should -Not -Match 'New-RAGpsCiIndex'
        (Get-RAGsFunctionText 'Complete-RAGraphStageRun') | Should -Match ([regex]::Escape('$script:RAGpsCiCache = @{}'))
    }
    It 'the CI index is made again when the lookup cache hands back other rows, and kept while it hands back the same ones' {
        $rows1 = @([pscustomobject]@{ _ciKey = 'k1'; si_ci_id = 'A' }); $rows2 = @([pscustomobject]@{ _ciKey = 'k1'; si_ci_id = 'B' })
        $script:LetAnswer = @{ VarName = ''; Rows = $rows1; ColumnTypes = [ordered]@{ _ciKey = 'string'; si_ci_id = 'string' } }
        Mock Get-SIHybridLetRows { $script:LetAnswer }
        $wsBefore = $global:SI_WorkspaceResourceId; $global:SI_WorkspaceResourceId = '/subscriptions/x/resourceGroups/y/providers/Microsoft.OperationalInsights/workspaces/z'
        $q = "let _ciLink = SI_CI_CL | project _ciKey, si_ci_id;`nlet _ciPeer = SI_CI_CL | project _peerKey;"
        $script:RAGpsCiCache = @{}
        $i1 = Get-RAGpsCiIndexOnce -Query $q -Name '_ciLink' -Key '_ciKey'
        $i2 = Get-RAGpsCiIndexOnce -Query $q -Name '_ciLink' -Key '_ciKey'
        [object]::ReferenceEquals($i1, $i2) | Should -BeTrue
        $script:LetAnswer = @{ VarName = ''; Rows = $rows2; ColumnTypes = [ordered]@{ _ciKey = 'string'; si_ci_id = 'string' } }
        $i3 = Get-RAGpsCiIndexOnce -Query $q -Name '_ciLink' -Key '_ciKey'
        [object]::ReferenceEquals($i1, $i3) | Should -BeFalse
        $i3.Index['k1'][0].si_ci_id | Should -Be 'B'
        $script:RAGpsCiCache = @{}; $global:SI_WorkspaceResourceId = $wsBefore
    }
}

Describe 'the pure parts against the base' {
    BeforeAll { $script:B = Import-RAGsBase }
    It 'a set comes back exactly: every character, once each (ordinal), in ordinal order, the ten-credential cut after the sort' {
        $vals = @('b', 'a', 'a ', 'A', '', "x`u{1f}y", 'p|q,r', "`u{1D49C}", "`u{E000}", "`u{FF21}", 'a')
        $enc = (@($vals | ForEach-Object { '{0}:{1}' -f $_.Length, $_ }) -join '')
        $got = ConvertFrom-RAGpsSetText -Text $enc
        $exp = & $script:B { param($v) Get-RAGpsSortedSet -Values $v } $vals
        (ConvertTo-RAGsValueText $got) | Should -BeExactly (ConvertTo-RAGsValueText $exp)
        $got10 = ConvertFrom-RAGpsSetText -Text $enc -Take 3
        @($got10) | Should -Be @($exp[0..2])
        (ConvertFrom-RAGpsSetText -Text $null).Count | Should -Be 0
        # the compiled helper: it builds (pwsh 7), and its set and packed-row readers answer exactly the PowerShell ones
        $fx = Get-RAGpsFastType
        $fx | Should -Not -BeNullOrEmpty -Because ('the compiled helper must build: ' + (Get-RAGpsFastType -Reason))
        (ConvertTo-RAGsValueText ($fx::DecodeSet($enc, 0))) | Should -BeExactly (ConvertTo-RAGsValueText $got)
        (ConvertTo-RAGsValueText ($fx::DecodeSet($enc, 3))) | Should -BeExactly (ConvertTo-RAGsValueText $got10)
        (ConvertTo-RAGsValueText ($fx::DecodeSet($enc, 30))) | Should -BeExactly (ConvertTo-RAGsValueText (ConvertFrom-RAGpsSetText -Text $enc -Take 30))
        $packed = (@('AB12', '', "x`u{1f}|:y", "`u{1D49C}") | ForEach-Object { '{0}:{1}' -f $_.Length, $_ }) -join ''
        (ConvertTo-RAGsValueText ($fx::Unpack($packed, 4))) | Should -BeExactly (ConvertTo-RAGsValueText (ConvertFrom-RAGpsPackedRow -Text $packed -Fields 4))
        { ConvertFrom-RAGpsPackedRow -Text ($packed + 'x') -Fields 4 } | Should -Throw
        { $fx::Unpack($packed + 'x', 4) } | Should -Throw
        { ConvertFrom-RAGpsSetText -Text '5:ab' } | Should -Throw
        { ConvertFrom-RAGpsSetText -Text 'x:ab' } | Should -Throw
    }
    It 'a target CI row: the compiled helper reads it as the base does, or says it cannot' {
        $fx = Get-RAGpsFastType
        foreach ($t in @($null, '', ' 2 ', '1.7', '-0.5', 'true', 'TRUE', 'False', 'abc', '1e3', [int]3, '99999999999')) {
            $pe = [pscustomobject]@{ _peerKey = 'k'; peer_tier = $t; peer_cmdb_id = 'T1'; peer_cmdb_name = $null; peer_cmdb_criticality = 'High'; peer_cmdb_data_sensitivity = '' }
            $m = $fx::PeerMemo($pe)
            $bt = & $script:B { param($x) $v = Get-RAGpsValue -Row $x -Name 'peer_tier'; $i = $null; $err = $false; try { $i = ConvertTo-RAGpsInt $v } catch { $err = $true }; @{ Tier = $i; Err = $err; Level = $(if ($err) { '' } else { Get-RAGpsTierLevel $i }); Raw = (ConvertTo-RAGpsKqlString $v) } } $pe
            if ($bt.Err) { $m | Should -BeNullOrEmpty -Because "the base throws on '$t': the helper must leave it to PowerShell"; continue }
            if ($null -eq $m) { continue }   # left to PowerShell: allowed
            (ConvertTo-RAGsValueText $m['Tier']) | Should -BeExactly (ConvertTo-RAGsValueText $bt.Tier) -Because "tier '$t'"
            $m['Level'] | Should -BeExactly $bt.Level
            $m['RawTTier'] | Should -BeExactly $bt.Raw
            $m['CmdbId'] | Should -BeExactly 'T1'; $m['CmdbName'] | Should -BeExactly ''; $m['CmdbCrit'] | Should -BeExactly 'High'
        }
    }
    It 'the case rules per distinct text are the base''s own (entry vector, target type)' {
        foreach ($edge in 'contains', 'CONTAINS', 'contains ', "conta`u{131}ns", 'has credentials of', 'Frequently Logged In By', 'member of', '') {
            foreach ($label in 'entra-userCookie', 'entra-userCookie ', 'Entra-userCookie', 'openai-api-key', 'user', '') {
                $cls = Get-RAGpsDeviceEdgeClass -DeviceEdge $edge; $kv = Get-RAGpsKnownSecretIndex -Label $label
                $mine = switch ($cls) { 1 { if ($kv -gt 0) { $script:RAGpsKnownSecret[$kv - 1][1] } else { 'Other secret: ' + $label } } 2 { 'Owner / cached credential' } 3 { 'Interactive logon' } default { $edge } }
                $mine | Should -BeExactly (& $script:B { param($e, $l) Get-RAGpsEntryVector -DeviceEdge $e -FirstHopLabel $l } $edge $label)
                (Get-RAGpsEntryVector -DeviceEdge $edge -FirstHopLabel $label) | Should -BeExactly $mine
            }
        }
        foreach ($l in 'microsoft.storage/storageaccounts', 'Microsoft.Storage/StorageAccounts', 'microsoft.storage/storageaccounts ', 'microsoft.web/sites', '') {
            (Test-RAGpsStorageLabel -Label $l) | Should -Be ((& $script:B { param($x) Get-RAGpsTargetType -TargetLabel $x } $l).Type -eq 'Storage account')
        }
    }
    It 'the weight plan gives the base''s weights, row for row' {
        $rows = @(@{ cmdbCriticality = ' High ' }, @{ cmdbCriticality = 'HIGH'; AssetType = 'Endpoint' }, @{ cmdbCriticality = 'medium'; Target_Tier = 0 }, @{ }, @{ si_class = 'Device'; cmdbDataSensitivity = 'SECRET' })
        foreach ($cfg in $script:Weights) {
            $plan = Get-RAGpsWeightPlan -Config $cfg
            foreach ($r in $rows) {
                $b = & $script:B { param($x, $c) Get-RAGpsWeight -Row $x -Config $c } $r $cfg
                $n = Get-RAGpsWeight -Row $r -Plan $plan
                $n.Factor | Should -Be $b.Factor; $n.Factor.GetType() | Should -Be $b.Factor.GetType(); $n.Detailed | Should -BeExactly $b.Detailed
                # the columns a row sets read over the CI's: the same as one row holding both
                $over = [ordered]@{ AssetType = 'Endpoint' }; $all = [ordered]@{}; foreach ($k in $r.Keys) { $all[$k] = $r[$k] }; $all['AssetType'] = 'Endpoint'
                (Get-RAGpsWeight -Row $r -Plan $plan -Over $over).Factor | Should -Be (& $script:B { param($x, $c) Get-RAGpsWeight -Row $x -Config $c } $all $cfg).Factor
            }
        }
    }
}

Describe 'base and this code on the same graph: every seed, row for row' -Skip:(-not $script:HasSql) {
    BeforeAll {
        $script:B = Import-RAGsBase
        $script:Db = New-RAGsDatabase -Prefix 'si_test_gpssets_'
        $script:Seeds = @(
            @{ Name = 'seed 11'; G = (New-RAGsGraph -Devices 40 -Seed 11) },
            @{ Name = 'seed 23'; G = (New-RAGsGraph -Devices 60 -Seed 23) },
            @{ Name = 'seed 37'; G = (New-RAGsGraph -Devices 25 -Seed 37) },
            @{ Name = 'adversarial'; G = (Add-RAGsAdversarial -Graph (New-RAGsGraph -Devices 30 -Seed 51)) })
        $script:BaseSecs = 0.0; $script:NewSecs = 0.0; $script:Compared = 0L
        function script:Get-Side {
            <# One slice through one side: its path rows, its report rows. #>
            param([string]$Side, $Stream, [int]$RunNo, [long]$Count, [long]$Index, [string]$Grain, $Ci, $Weights, [string[]]$FinalIds)
            $sw = [Diagnostics.Stopwatch]::StartNew()
            if ($Side -eq 'base') {
                $res = & $script:B {
                    param($s, $r, $c, $i, $g, $ci, $w, $f)
                    $link = New-RAGpsCiIndex -Rows $ci.LinkRows -Key '_ciKey' -Columns $ci.LinkCols
                    $peer = New-RAGpsCiIndex -Rows $ci.PeerRows -Key '_peerKey' -Columns $ci.PeerCols
                    $data = Get-RAGpsSliceData -Stream $s -RunNo $r -Count $c -Index $i
                    $pr = ConvertTo-RAGpsPathRows -Data $data -Grain $g -Count $c -Index $i
                    if ($g -eq 'Detailed') { $rows = ConvertTo-RAGpsDetailedRows -Paths $pr.Rows -Enrich $data.Enrich -Link $link -Peer $peer -Weights $w -FinalIds $f }
                    else { $rows = ConvertTo-RAGpsSummaryRows -Paths $pr.Rows -Enrich $data.Enrich -Link $link -Weights $w -FinalIds $f }
                    @{ Paths = @($pr.Rows); Other = [long]$pr.OtherPart; Rows = @($rows); Data = $data; Link = $link; Peer = $peer }
                } $Stream $RunNo $Count $Index $Grain $Ci $Weights $FinalIds
            } else {
                $link = New-RAGpsCiIndex -Rows $Ci.LinkRows -Key '_ciKey' -Columns $Ci.LinkCols
                $peer = New-RAGpsCiIndex -Rows $Ci.PeerRows -Key '_peerKey' -Columns $Ci.PeerCols
                $data = Get-RAGpsSliceData -Stream $Stream -RunNo $RunNo -Count $Count -Index $Index -Grain $Grain
                $pr = ConvertTo-RAGpsPathRows -Data $data -Grain $Grain -Count $Count -Index $Index
                if ($Grain -eq 'Detailed') { $rows = ConvertTo-RAGpsDetailedRows -Paths $pr.Rows -Enrich $data.Enrich -Link $link -Peer $peer -Weights $Weights -FinalIds $FinalIds }
                else { $rows = ConvertTo-RAGpsSummaryRows -Paths $pr.Rows -Enrich $data.Enrich -Link $link -Weights $Weights -FinalIds $FinalIds }
                $res = @{ Paths = @($pr.Rows); Other = [long]$pr.OtherPart; Rows = @($rows); Data = $data; Link = $link; Peer = $peer }
            }
            $sw.Stop()
            if ($Side -eq 'base') { $script:BaseSecs += $sw.Elapsed.TotalSeconds } else { $script:NewSecs += $sw.Elapsed.TotalSeconds }
            $res
        }
        function script:Get-BaseTail {
            <# The BASE's rest of the query over THIS code's path rows (in the defined order): the report rows the base makes
               from paths in that order -- what this code's rows must equal, order included. #>
            param([string]$Grain, [object[]]$Paths, $Enrich, $Link, $Peer, $Weights, [string[]]$FinalIds = @())
            $rows = & $script:B {
                param($g, $p, $e, $l, $pe, $w, $f)
                if ($g -eq 'Detailed') { ConvertTo-RAGpsDetailedRows -Paths $p -Enrich $e -Link $l -Peer $pe -Weights $w -FinalIds $f }
                else { ConvertTo-RAGpsSummaryRows -Paths $p -Enrich $e -Link $l -Weights $w -FinalIds $f }
            } $Grain $Paths $Enrich $Link $Peer $Weights $FinalIds
            # (the function hands its rows on as ONE array: that array, never wrapped once more)
            if ($null -eq $rows) { return , ([object[]]@()) }
            return , ([object[]]$rows)
        }
        function script:Test-RAGsDefinedOrder {
            <# Whether path rows are in the defined order: device key, then target key (both as the slice statement orders
               them: the binary key, i.e. its upper-case hex), each pair once (Detailed) or together (Summary). #>
            param([object[]]$Paths)
            $prev = $null
            foreach ($p in @($Paths)) {
                $k = ([string]$p['_K']).ToUpperInvariant() + '|' + (Get-RAGpsHex -Text ([string]$p['TargetAzureAssetId'])).Substring(0, 32).ToUpperInvariant()
                if ($null -ne $prev -and [string]::CompareOrdinal($prev, $k) -gt 0) { return $false }
                $prev = $k
            }
            $true
        }
    }
    AfterAll { Remove-RAGsDatabase $script:Db }

    It 'the compiled helper cannot be built (Add-Type fails): the slices are made in PowerShell, the same rows, and the run says so ONCE with the reason and the counts' {
        Reset-RAGsState
        $seed = $script:Seeds[0]
        $stream = @{ Invoke = $script:Db.Seam; Grain = 'Detailed'; RunKey = 'Detailed|2026-11-28T09:00:00.000' }
        $set = Sync-RAGraphStage -Stream $stream -Hunt (New-RAGsHunt -Graph $seed.G) -TargetRows 60 -Pause { }
        $ci = New-RAGsCiFor -Graph $seed.G
        $good = Get-Side -Side new -Stream $stream -RunNo $set.RunNo -Count 3 -Index 1 -Grain Detailed -Ci $ci -Weights $script:Weights[1] -FinalIds @()
        $keep = @{ T = $script:RAGpsFastTypeObj; B = $script:RAGpsFastBroken; E = $script:RAGpsFastError; U = $script:RAGpsFastUsed; W = $script:RAGpsFastWhy; S = $script:RAGpsFastSaid }
        $script:RAGpsFastTypeObj = $null; $script:RAGpsFastBroken = $false; $script:RAGpsFastError = $null
        $script:RAGpsFastUsed = @{ PathRows = 0; PathRowsPs = 0; Detailed = 0; DetailedPs = 0; PeerPs = 0; Threw = 0 }; $script:RAGpsFastWhy = ''; $script:RAGpsFastSaid = $false
        # a helper source that does not compile: a new name, so Add-Type is really asked, and really fails
        Mock Get-RAGpsFastSource { 'namespace SecurityInsight.GraphPathFast.@@NS@@ { public static class Fast { this does not compile } }' }
        $warn = New-Object System.Collections.Generic.List[string]; $phases = New-Object System.Collections.Generic.List[string]
        try {
            Get-RAGpsFastType | Should -BeNullOrEmpty
            [string](Get-RAGpsFastType -Reason) | Should -Not -BeNullOrEmpty
            $bad = Get-Side -Side new -Stream $stream -RunNo $set.RunNo -Count 3 -Index 1 -Grain Detailed -Ci $ci -Weights $script:Weights[1] -FinalIds @()
            $script:RAGpsFastUsed['PathRowsPs'] | Should -Be 1
            $script:RAGpsFastUsed['DetailedPs'] | Should -Be 1
            $script:RAGpsFastUsed['PathRows'] | Should -Be 0
            $script:RAGpsFastUsed['Detailed'] | Should -Be 0
            Write-RAGpsFastNote -Stream $stream -Warn { param($t) $warn.Add($t) }.GetNewClosure() -Phase { param($ph, $n) $phases.Add(('{0}={1}' -f $ph, $n)) }.GetNewClosure()
            Write-RAGpsFastNote -Stream $stream -Warn { param($t) $warn.Add($t) }.GetNewClosure() -Phase { param($ph, $n) $phases.Add(('{0}={1}' -f $ph, $n)) }.GetNewClosure()
            # the run's own end says it through the engine's warning (Write-RAGraphStageNote), once per process
            $script:RAGpsFastSaid = $false; $script:RAGsLog.Clear()
            Write-RAGraphStageNote; Write-RAGraphStageNote
            $engineWarn = @($script:RAGsLog | Where-Object { $_ -like 'WARN *without its compiled helper*' })
        } finally {
            $script:RAGpsFastTypeObj = $keep.T; $script:RAGpsFastBroken = $keep.B; $script:RAGpsFastError = $keep.E
            $script:RAGpsFastUsed = $keep.U; $script:RAGpsFastWhy = $keep.W; $script:RAGpsFastSaid = $keep.S
        }
        $d = New-Object System.Collections.Generic.List[string]
        Compare-RAGsRows -Tag 'helper not built: paths' -Base $good.Paths -New $bad.Paths -Diff $d
        Compare-RAGsRows -Tag 'helper not built: rows' -Base $good.Rows -New $bad.Rows -Diff $d
        $d.Count | Should -Be 0 -Because ($d -join ' ; ')
        $warn.Count | Should -Be 1
        $warn[0] | Should -Match 'could not be built'
        $warn[0] | Should -Match ([regex]::Escape('1 slice(s) read their paths and 1 slice(s) built their rows in PowerShell'))
        @($phases) | Should -Be @('attack-path report: slices built without the compiled helper=2', 'attack-path report: target CI rows read without the compiled helper=0')
        $engineWarn.Count | Should -Be 1
        $script:RAStreamOn = $true; $script:RAStream = $stream
        Complete-RAGraphStageRun
        $script:RAStreamOn = $false; $script:RAStream = $null
    }
    It 'the compiled helper THROWS on a slice: that slice is built in PowerShell (the same rows), one warning at once, counted for the run''s note' {
        Reset-RAGsState
        $seed = $script:Seeds[0]
        $stream = @{ Invoke = $script:Db.Seam; Grain = 'Detailed'; RunKey = 'Detailed|2026-11-28T09:30:00.000' }
        $set = Sync-RAGraphStage -Stream $stream -Hunt (New-RAGsHunt -Graph $seed.G) -TargetRows 60 -Pause { }
        $ci = New-RAGsCiFor -Graph $seed.G
        $good = Get-Side -Side new -Stream $stream -RunNo $set.RunNo -Count 3 -Index 2 -Grain Detailed -Ci $ci -Weights $script:Weights[1] -FinalIds @()
        $keep = @{ U = $script:RAGpsFastUsed; W = $script:RAGpsFastWhy; S = $script:RAGpsFastSaid; T = $script:RAGpsFastThrowSaid }
        $script:RAGpsFastUsed = @{ PathRows = 0; PathRowsPs = 0; Detailed = 0; DetailedPs = 0; PeerPs = 0; Threw = 0 }; $script:RAGpsFastWhy = ''; $script:RAGpsFastSaid = $false; $script:RAGpsFastThrowSaid = $false
        Mock Invoke-RAGpsFastDetailed { throw [System.InvalidCastException]::new('Unable to cast a value of another type') }
        try {
            $script:RAGsLog.Clear()
            $bad = Get-Side -Side new -Stream $stream -RunNo $set.RunNo -Count 3 -Index 2 -Grain Detailed -Ci $ci -Weights $script:Weights[1] -FinalIds @()
            $bad2 = Get-Side -Side new -Stream $stream -RunNo $set.RunNo -Count 3 -Index 2 -Grain Detailed -Ci $ci -Weights $script:Weights[1] -FinalIds @()
            $u = $script:RAGpsFastUsed.Clone()
            $warn = @($script:RAGsLog | Where-Object { $_ -like 'WARN *compiled helper failed on the report rows*' })
        } finally { $script:RAGpsFastUsed = $keep.U; $script:RAGpsFastWhy = $keep.W; $script:RAGpsFastSaid = $keep.S; $script:RAGpsFastThrowSaid = $keep.T }
        $d = New-Object System.Collections.Generic.List[string]
        Compare-RAGsRows -Tag 'helper threw: rows' -Base $good.Rows -New $bad.Rows -Diff $d
        Compare-RAGsRows -Tag 'helper threw: rows again' -Base $good.Rows -New $bad2.Rows -Diff $d
        $d.Count | Should -Be 0 -Because ($d -join ' ; ')
        $u['Threw'] | Should -Be 2
        $u['DetailedPs'] | Should -Be 2
        $warn.Count | Should -Be 1
        $warn[0] | Should -Match 'another type'
        $script:RAStreamOn = $true; $script:RAStream = $stream
        Complete-RAGraphStageRun
        $script:RAStreamOn = $false; $script:RAStream = $null
    }
    It 'every slice used the compiled helper: no note at all' {
        $keep = @{ U = $script:RAGpsFastUsed; S = $script:RAGpsFastSaid }
        $script:RAGpsFastUsed = @{ PathRows = 4; PathRowsPs = 0; Detailed = 4; DetailedPs = 0; PeerPs = 0 }; $script:RAGpsFastSaid = $false
        $warn = New-Object System.Collections.Generic.List[string]
        try { Write-RAGpsFastNote -Warn { param($t) $warn.Add($t) }.GetNewClosure() -Phase { param($ph, $n) $warn.Add($ph) }.GetNewClosure() } finally { $script:RAGpsFastUsed = $keep.U; $script:RAGpsFastSaid = $keep.S }
        $warn.Count | Should -Be 0
    }
    It '<Name>: the same rows as the base (multiset), in the defined order (device key, target key), compiled = PowerShell' -ForEach @(
        @{ Name = 'seed 11'; Ix = 0 }, @{ Name = 'seed 23'; Ix = 1 }, @{ Name = 'seed 37'; Ix = 2 }, @{ Name = 'adversarial'; Ix = 3 }
    ) {
        $seed = $script:Seeds[$Ix]
        Reset-RAGsState
        $stream = @{ Invoke = $script:Db.Seam; Grain = 'Detailed'; RunKey = ('Detailed|2026-11-28T0{0}:00:00.000' -f $Ix) }
        $set = Sync-RAGraphStage -Stream $stream -Hunt (New-RAGsHunt -Graph $seed.G) -TargetRows 60 -Pause { }
        $ci = New-RAGsCiFor -Graph $seed.G
        $diff = New-Object System.Collections.Generic.List[string]
        $rowsSeen = 0L
        foreach ($count in 1, 3, 8) {
            foreach ($grain in 'Detailed', 'Summary') {
                $wi = 0
                foreach ($w in $script:Weights) {
                    $final = @()
                    for ($i = 0L; $i -lt $count; $i++) {
                        $b = Get-Side -Side base -Stream $stream -RunNo $set.RunNo -Count $count -Index $i -Grain $grain -Ci $ci -Weights $w -FinalIds $final
                        $n = Get-Side -Side new -Stream $stream -RunNo $set.RunNo -Count $count -Index $i -Grain $grain -Ci $ci -Weights $w -FinalIds $final
                        $tag = '{0} {1} {2}/{3} weights {4}' -f $seed.Name, $grain, ($i + 1), $count, $wi
                        $bp = Get-RAGsRowsHash -Rows $b.Paths; $np = Get-RAGsRowsHash -Rows $n.Paths
                        $br = Get-RAGsRowsHash -Rows $b.Rows; $nr = Get-RAGsRowsHash -Rows $n.Rows
                        # coordinator 2026-11-28 (option a): the base's order is undefined (its SQL has no ORDER BY and its
                        # closing sort does not reorder), so the gate is: the same rows as the base (multiset), and THIS
                        # code's order = the defined one (path rows by device key, then target key; the report rows as the
                        # base's own rest of the query makes them from paths in that order)
                        if ($bp.Multiset -ne $np.Multiset) { $diff.Add("$tag paths (multiset): base $($bp.Count) / new $($np.Count)") }
                        if (-not (Test-RAGsDefinedOrder -Paths $n.Paths)) { $diff.Add("$tag paths not in the defined order (device key, target key)") }
                        if ($br.Multiset -ne $nr.Multiset) { Compare-RAGsRows -Tag ("$tag vs base") -Base $b.Rows -New $n.Rows -Diff $diff }
                        $exp = Get-BaseTail -Grain $grain -Paths $n.Paths -Enrich $n.Data.Enrich -Link $b.Link -Peer $b.Peer -Weights $w -FinalIds $final
                        Compare-RAGsRows -Tag ("$tag vs the defined order") -Base $exp -New $n.Rows -Diff $diff
                        if ($b.Other -ne $n.Other) { $diff.Add("$tag the principals of another slice: base $($b.Other) / new $($n.Other)") }
                        # the compiled helper and the PowerShell loop give the same rows in the same order
                        if ($grain -eq 'Detailed' -and $count -le 3) {
                            $global:SI_RAGpsFastOff = $true
                            try { $ps = Get-Side -Side new -Stream $stream -RunNo $set.RunNo -Count $count -Index $i -Grain $grain -Ci $ci -Weights $w -FinalIds $final } finally { $global:SI_RAGpsFastOff = $false }
                            Compare-RAGsRows -Tag ("$tag compiled vs PowerShell paths") -Base $ps.Paths -New $n.Paths -Diff $diff
                            Compare-RAGsRows -Tag ("$tag compiled vs PowerShell rows") -Base $ps.Rows -New $n.Rows -Diff $diff
                        }
                        $rowsSeen += $br.Count
                        if ($i -eq 0 -and $count -eq 1 -and $grain -eq 'Detailed' -and $wi -eq 0) { $br.Count | Should -BeGreaterThan 10 }
                    }
                    $wi++
                }
            }
        }
        # excluded configuration ids (one of the report's own ids, and one that is not)
        $b0 = Get-Side -Side base -Stream $stream -RunNo $set.RunNo -Count 1 -Index 0 -Grain Detailed -Ci $ci -Weights $null -FinalIds @()
        $ex = @([string]$b0.Rows[0].ConfigurationId, 'nobody->nothing')
        $b1 = Get-Side -Side base -Stream $stream -RunNo $set.RunNo -Count 1 -Index 0 -Grain Detailed -Ci $ci -Weights $script:Weights[1] -FinalIds $ex
        $n1 = Get-Side -Side new -Stream $stream -RunNo $set.RunNo -Count 1 -Index 0 -Grain Detailed -Ci $ci -Weights $script:Weights[1] -FinalIds $ex
        $b1.Rows.Count | Should -BeLessThan $b0.Rows.Count
        if ((Get-RAGsRowsHash -Rows $b1.Rows).Multiset -ne (Get-RAGsRowsHash -Rows $n1.Rows).Multiset) { Compare-RAGsRows -Tag ('{0} excluded ids vs base' -f $seed.Name) -Base $b1.Rows -New $n1.Rows -Diff $diff }
        Compare-RAGsRows -Tag ('{0} excluded ids, the defined order' -f $seed.Name) -Base (Get-BaseTail -Grain Detailed -Paths $n1.Paths -Enrich $n1.Data.Enrich -Link $b1.Link -Peer $b1.Peer -Weights $script:Weights[1] -FinalIds $ex) -New $n1.Rows -Diff $diff
        # the answers the report loop reads (rows, a slice's count, the Summary's groups, a row split), through each side's hook
        $script:RAStreamOn = $true; $script:RAStream = $stream
        foreach ($form in @(@{ G = 'Detailed'; C = 3; I = 1; Rc = 1; Ri = 0; Count = $false; Keys = $null }, @{ G = 'Detailed'; C = 3; I = 2; Rc = 1; Ri = 0; Count = $true; Keys = $null },
                            @{ G = 'Detailed'; C = 1; I = 0; Rc = 3; Ri = 1; Count = $false; Keys = $null }, @{ G = 'Summary'; C = 1; I = 0; Rc = 1; Ri = 0; Count = $true; Keys = @('Subcategory', 'CriticalityTier') })) {
            $q = Get-RAGsRendered -Query (Get-RAGsCatalogQuery $form.G) -Count $form.C -Index $form.I -RowCount $form.Rc -RowIndex $form.Ri -AsCount:([bool]$form.Count) -GroupKeys $form.Keys
            $plan = Get-RAGraphStagePlan -Query $q
            $plan | Should -Not -BeNullOrEmpty
            $bs = Get-Side -Side base -Stream $stream -RunNo $set.RunNo -Count $form.C -Index $form.I -Grain $form.G -Ci $ci -Weights $null -FinalIds @()
            $ns = Get-Side -Side new -Stream $stream -RunNo $set.RunNo -Count $form.C -Index $form.I -Grain $form.G -Ci $ci -Weights $null -FinalIds @()
            $ba = & $script:B { param($p, $d, $l, $pe) Invoke-RAGraphStageAnswer -Plan $p -Data $d -Link $l -Peer $pe } $plan $bs.Data $bs.Link $bs.Peer
            $na = Invoke-RAGraphStageAnswer -Plan $plan -Data $ns.Data -Link $ns.Link -Peer $ns.Peer
            $bh = Get-RAGsRowsHash -Rows @($ba._SIDirectRows); $nh = Get-RAGsRowsHash -Rows @($na._SIDirectRows)
            if (-not [bool]$form.Count) {
                $exp = Get-BaseTail -Grain $form.G -Paths $ns.Paths -Enrich $ns.Data.Enrich -Link $bs.Link -Peer $bs.Peer -Weights $null -FinalIds @()
                if ($form.Rc -gt 1) { $exp = @(& $script:B { param($rows, $rc, $ri) @($rows | Where-Object { (Get-RAGpsRowSplitPart -Row $_ -RowCount $rc) -eq [long]$ri }) } $exp $form.Rc $form.Ri) }
                if ((Get-RAGsRowsHash -Rows $exp).Ordered -ne $nh.Ordered) { $diff.Add(('{0} answer {1} C{2} I{3} R{4}/{5}: not the defined order' -f $seed.Name, $form.G, $form.C, $form.I, $form.Ri, $form.Rc)) }
            }
            if ($bh.Multiset -ne $nh.Multiset) { $diff.Add(('{0} answer {1} C{2} I{3} R{4}/{5} count {6}: base {7} / new {8} rows' -f $seed.Name, $form.G, $form.C, $form.I, $form.Ri, $form.Rc, $form.Count, $bh.Count, $nh.Count)) }
        }
        $script:RAStreamOn = $false; $script:RAStream = $null
        $script:Compared += $rowsSeen
        Write-Host ("RAGS-SETS {0}: {1:N0} report rows compared at 1 / 3 / 8 slices x Detailed / Summary x 3 weight plans, {2} different; time so far base {3:N1}s, this code {4:N1}s" -f $seed.Name, $rowsSeen, $diff.Count, $script:BaseSecs, $script:NewSecs)
        if ($diff.Count) { Write-Host ('RAGS-SETS DIFF ' + (($diff | Select-Object -First 8) -join ' ; ')) }
        $diff.Count | Should -Be 0
        $script:RAGpsFastUsed['Detailed'] | Should -BeGreaterThan 0 -Because 'the compiled helper made the rows'
        $script:RAGpsFastUsed['PathRows'] | Should -BeGreaterThan 0
        $script:RAStreamOn = $true; $script:RAStream = $stream
        Complete-RAGraphStageRun
        $script:RAStreamOn = $false; $script:RAStream = $null
    }
}
