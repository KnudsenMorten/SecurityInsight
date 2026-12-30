#Requires -Version 5.1
<#
    DATA-SI3-041 -- THE COLLECTIONS' WORKING FILES DO NOT STAY IN THE TEMP FOLDER.

    The Output stage of every Asset Profiling engine (engine\asset-profiling\stages\Invoke-Output.ps1) wrote
    <temp>\si-out-<RunId>\<engine>_Classification.json / .csv (the JSON and "Excel" outputs) and never removed them -- on a
    VM every run left a folder of tenant data behind. Nothing reads the files after the stage (the run's outcome reads only
    the result TEXT). Now (review round): the stage writes NO JSON / Excel files at all and says so ("not written: file
    outputs are not kept"); folders earlier versions left (si-out-*, older than 2 days) are removed.
    The Risk Analysis Top 50 download (Get-RATop50CachedFile) removes its temp file in a finally -- also after a partial
    download. Offline. PS 5.1 and pwsh 7.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\asset-profiling\_shared\Write-SIStyle.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-CollectParts.ps1')
    . (Join-Path $script:SIRoot 'engine\data-model\SI-RecordCapture.ps1')
    . (Join-Path $script:SIRoot 'engine\data-model\SI-RecordSql.ps1')
    . (Join-Path $script:SIRoot 'engine\data-model\SI-RecordHandover.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-RunOutcome.ps1')
    . (Join-Path $script:SIRoot 'engine\asset-profiling\stages\Invoke-Output.ps1')
    $script:Temp = [System.IO.Path]::GetTempPath()

    # the stage's input and its Log Analytics edge (no database output: no records captured)
    $script:Edges = {
        function Read-SIStageShards { @($script:StageRecords) }
        function Write-SIClassificationToLogAnalytics {
            param($RunContext, $Records, $Built, [switch]$RowsOnly)
            # what the files look like WHILE the stage runs (they are written before Log Analytics)
            $script:SeenDuring = @(Get-ChildItem -LiteralPath $script:RunDir -File -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
            if ($script:LaMode -eq 'throw') { throw 'the row builder threw' }
            'OK -- 2 rows -> SI_PublicIP_Profile_CL'
        }
    }
    function script:Invoke-Stage {
        param([string[]]$Sinks = @('JSON', 'Excel'), [string]$La = 'ok')
        . $script:Edges
        $global:SIRecordCaptureState = $null
        $script:LaMode = $La; $script:SeenDuring = $null
        $script:RunId = 't041-' + [guid]::NewGuid().ToString('N').Substring(0, 8)
        $script:RunDir = Join-Path $script:Temp ('si-out-' + $script:RunId)
        $script:StageRecords = @([pscustomobject]@{ AssetId = 'a1' }, [pscustomobject]@{ AssetId = 'a2' })
        $ctx = [pscustomobject]@{ Engine = 'publicip'; Sinks = $Sinks; RunId = $script:RunId; CollectionTime = [datetime]::UtcNow; WhatIf = $false
                                  StorageContext = [pscustomobject]@{ Mode = 'Real' }; StagingContainer = 'c'; ShardIndex = 0; ShardCount = 1 }
        Invoke-SIOutput -RunContext $ctx 3>$null 6>$null
    }
}

AfterAll {
    Remove-Variable -Name SIRecordCaptureState -Scope Global -ErrorAction SilentlyContinue
}

Describe 'DATA-SI3-041 (review): the Output stage writes NO JSON / Excel files' -Tag 'none' {
    It 'a run that lists JSON and Excel: nothing is written anywhere, each says so in plain words, and the run is a success' {
        $r = Invoke-Stage -Sinks @('JSON', 'Excel', 'LA')
        @($script:SeenDuring).Count | Should -Be 0
        Test-Path -LiteralPath $script:RunDir | Should -BeFalse -Because 'no working folder is made at all'
        $r.SinkResults['JSON']  | Should -Be 'not written: file outputs are not kept'
        $r.SinkResults['Excel'] | Should -Be 'not written: file outputs are not kept'
        $r.SinkResults['LA']    | Should -Match '^OK -- '
        (Get-SISinkOutcome -SinkResults $r.SinkResults).ExitReason | Should -Be 'success' -Because 'not keeping files is not a failed output'
        # round 2: the summary counts written and not-written apart (it said 3/3 sink(s) OK when only LA was written)
        $r.Summary | Should -Match '^2 rows -> 1/1 sink\(s\) OK, 2 not written \(file outputs are not kept\) \['
        $r.Summary | Should -Match 'JSON=NOT-WRITTEN'; $r.Summary | Should -Match 'Excel=NOT-WRITTEN'; $r.Summary | Should -Match 'LA=OK'
    }
    It 'a run whose stage FAILS: it still throws, and still nothing is on the disk' {
        { Invoke-Stage -Sinks @('JSON', 'Excel', 'LA') -La 'throw' } | Should -Throw -ExpectedMessage '*the row builder threw*'
        Test-Path -LiteralPath $script:RunDir | Should -BeFalse
    }
    It 'a run without the file outputs reports neither' {
        $r = Invoke-Stage -Sinks @('LA')
        $r.SinkResults.ContainsKey('JSON') | Should -BeFalse
        $r.SinkResults.ContainsKey('Excel') | Should -BeFalse
    }
    It 'WIRING: the stage writes no file of the records, makes no working folder, and clears the folders older versions left' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(([IO.Path]::Combine($script:SIRoot, 'engine', 'asset-profiling', 'stages', 'Invoke-Output.ps1')), [ref]$null, [ref]$null)
        $t = ($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-SIOutput' }, $true) | Select-Object -First 1).Extent.Text
        $t | Should -Not -Match 'Export-Csv|Out-File|_Classification\.(json|csv)|New-Item -Path \$outDir'
        $t | Should -Match ([regex]::Escape('$null = Remove-SIOutputLeftovers -Root ([System.IO.Path]::GetTempPath())'))
    }
}

Describe 'DATA-SI3-041: the folders earlier runs left (Remove-SIOutputLeftovers / Remove-SIOutputRunFolder)' {
    BeforeEach {
        $script:Root = Join-Path $script:Temp ('t041root-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $null = New-Item -ItemType Directory -Path $script:Root
        $old = [datetime]::UtcNow.AddDays(-3)
        foreach ($n in 'si-out-old', 'si-out-new', 'si-out-mine', 'other-old') {
            $d = New-Item -ItemType Directory -Path (Join-Path $script:Root $n)
            Set-Content -LiteralPath (Join-Path $d.FullName 'x.json') -Value '[]'
            if ($n -ne 'si-out-new') { $d.LastWriteTimeUtc = $old }
        }
    }
    AfterEach { Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue }
    It 'only si-out-* folders older than 2 days go; this run''s own, a fresh one and anything else stay' {
        Remove-SIOutputLeftovers -Root $script:Root -Keep 'si-out-mine' | Should -Be 1
        @(Get-ChildItem -LiteralPath $script:Root -Directory | ForEach-Object { $_.Name } | Sort-Object) | Should -Be @('other-old', 'si-out-mine', 'si-out-new')
    }
    It 'one folder is removed only when it is a si-out-* folder directly under the root' {
        Remove-SIOutputRunFolder -Path (Join-Path $script:Root 'other-old') -Root $script:Root | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $script:Root 'other-old') | Should -BeTrue
        Remove-SIOutputRunFolder -Path (Join-Path $script:Root 'si-out-new') -Root $script:Temp | Should -BeFalse -Because 'not under the given root'
        Test-Path -LiteralPath (Join-Path $script:Root 'si-out-new') | Should -BeTrue
        Remove-SIOutputRunFolder -Path (Join-Path $script:Root 'si-out-new') -Root $script:Root | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $script:Root 'si-out-new') | Should -BeFalse
        Remove-SIOutputRunFolder -Path (Join-Path $script:Root 'si-out-never-made') -Root $script:Root | Should -BeTrue
    }
    It 'a root that does not exist: nothing removed, no error' {
        Remove-SIOutputLeftovers -Root (Join-Path $script:Root 'nope') | Should -Be 0
    }
}

Describe 'DATA-SI3-041: the Risk Analysis Top 50 download leaves no temp file' {
    BeforeAll {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile(([IO.Path]::Combine($script:SIRoot, 'engine', 'risk-analysis', 'Invoke-RiskAnalysis.ps1')), [ref]$null, [ref]$null)
        $fn = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-RATop50CachedFile' }, $true) | Select-Object -First 1
        # the engine's own function text; its script-scope state ($script:_RA*, $script:_AISummaryMode) is read from GLOBALS
        # here, so the extracted function and this test see the same values whatever scope Pester runs it in
        # the storage calls and the warning are renamed to this test's fakes: a same-named function the loaded engine files
        # define in a nearer scope would otherwise answer instead (PowerShell looks up commands through the caller's scopes)
        $text = $fn.Extent.Text -replace '\$script:(_RA|_AISummaryMode)', '$global:$1' -replace '^function Get-RATop50CachedFile', 'function global:Get-RATop50CachedFile' `
            -replace '\bNew-SIAzStorageContext\b', 'New-T041StorageContext' -replace '\bGet-SIAzStorageBlobContent\b', 'Get-T041BlobContent' -replace '\bWrite-Warn2\b', 'Write-T041Warn'
        . ([scriptblock]::Create($text))
        function global:Write-T041Warn { param($m) $global:T041Warned.Add([string]$m) }
        function global:New-T041StorageContext { [CmdletBinding()] param($StorageAccountName, [switch]$UseConnectedAccount) [pscustomobject]@{ Name = 'ctx' } }
        # the download: writes what $global:T041Blob holds to -Destination; 'partial' writes half a file and then fails
        function global:Get-T041BlobContent {
            [CmdletBinding()]
            param($Container, $Blob, $Destination, $Context, [switch]$Force)
            $global:T041Downloaded = $Destination
            if ($global:T041Blob -eq 'partial') { Set-Content -LiteralPath $Destination -Value '{"Top":'; throw 'the connection was reset' }
            Set-Content -LiteralPath $Destination -Value $global:T041Blob
        }
        $global:_AISummaryMode = 'Consistent'
        $global:_RATop50StorageAcct = 'acct'; $global:_RATop50Container = 'c'; $global:_RATop50BlobName = 'b.json'
    }
    AfterAll {
        foreach ($f in 'Get-RATop50CachedFile', 'Write-T041Warn', 'New-T041StorageContext', 'Get-T041BlobContent') { Remove-Item -LiteralPath ('Function:\global:' + $f) -ErrorAction SilentlyContinue }
        foreach ($v in '_AISummaryMode', '_RATop50StorageAcct', '_RATop50Container', '_RATop50BlobName', '_RATop50Local', 'T041Warned', 'T041Downloaded', 'T041Blob') { Remove-Variable -Name $v -Scope Global -ErrorAction SilentlyContinue }
    }
    BeforeEach {
        $global:T041Warned = New-Object System.Collections.Generic.List[string]
        $global:T041Downloaded = $null
        $global:_RATop50Local = Join-Path $script:Temp ('t041-local-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.json')
    }
    AfterEach { Remove-Item -LiteralPath $global:_RATop50Local -Force -ErrorAction SilentlyContinue }
    It 'a download that fails half way: nothing is returned, and its temp file is gone' {
        $global:T041Blob = 'partial'
        Get-RATop50CachedFile | Should -BeNullOrEmpty
        $global:T041Downloaded | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath $global:T041Downloaded | Should -BeFalse
        @($global:T041Warned).Count | Should -Be 1
    }
    It 'a blob that does not parse: nothing is returned, and its temp file is gone' {
        $global:T041Blob = 'not json {'
        Get-RATop50CachedFile | Should -BeNullOrEmpty
        $global:T041Downloaded | Should -Not -BeNullOrEmpty
        Test-Path -LiteralPath $global:T041Downloaded | Should -BeFalse
    }
    It 'CONTROL: a good blob is returned and kept as the local copy; its temp file is gone' {
        $global:T041Blob = '{"GlobalScore":42}'
        $r = Get-RATop50CachedFile
        $r.Source | Should -Be 'blob'
        $r.Data.GlobalScore | Should -Be 42
        Test-Path -LiteralPath $global:T041Downloaded | Should -BeFalse
        Test-Path -LiteralPath $global:_RATop50Local | Should -BeTrue
    }
}
