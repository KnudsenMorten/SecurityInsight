#Requires -Version 5.1
<#
    AN AI REQUEST IS NEVER WRITTEN TO DISK (DATA-SI3-B013, 2026-12-22).

    Invoke-SIOpenAIClassifyBatch wrote the full Azure OpenAI request -- the prompt and up to 25 assets' data -- to
    <temp>\si-ai-dumps\ when $global:SI_DumpAIPayload or the env var SI_DUMP_AI_PAYLOAD was on, and never removed it. The
    switch is gone: the setting is RETIRED (the catalog's "retired" list and the container's copy of it), so a value left
    for it is ignored, and no shipped code reads either switch.
    Offline, mocked HTTP only: Invoke-SIOpenAIChat is a Pester mock -- ZERO real calls.
#>
BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $e = Join-Path $script:SIRoot 'engine'
    . (Join-Path (Join-Path $e '_shared') 'SI-OpenAIAuth.ps1')
    . (Join-Path (Join-Path $e '_shared') 'SI-AiBudget.ps1')
    . (Join-Path (Join-Path (Join-Path $e 'asset-profiling') 'shared') 'Test-SIAIEnabled.ps1')
    . (Join-Path (Join-Path (Join-Path $e 'asset-profiling') 'shared') 'SI-ClassifyAi.ps1')
    . (Join-Path (Join-Path (Join-Path $e 'asset-profiling') 'stages') 'Invoke-Classify.ps1')
    function script:Write-SIInfo { param($m) }
    $script:Bodies = New-Object System.Collections.Generic.List[string]
}
AfterAll {
    foreach ($g in 'SI_DumpAIPayload', 'OpenAI_endpoint', 'OpenAI_deployment') { Remove-Variable -Scope Global -Name $g -ErrorAction SilentlyContinue }
}

Describe 'the AI request is sent, never saved to disk (DATA-SI3-B013)' -Tag 'none' {

    It 'with both old switches on, no file is written and the request is still sent' {
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('sib013-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        New-Item -ItemType Directory -Force $tmp | Out-Null
        $saved = @{}; foreach ($v in 'TMPDIR', 'TMP', 'TEMP', 'SI_DUMP_AI_PAYLOAD') { $saved[$v] = [Environment]::GetEnvironmentVariable($v) }
        try {
            foreach ($v in 'TMPDIR', 'TMP', 'TEMP') { [Environment]::SetEnvironmentVariable($v, $tmp) }
            [Environment]::SetEnvironmentVariable('SI_DUMP_AI_PAYLOAD', '1')
            $global:SI_DumpAIPayload = $true
            $global:OpenAI_endpoint = 'https://x.openai.azure.com'
            $global:OpenAI_deployment = 'chat'
            Mock Invoke-SIOpenAIChat {
                param($Uri, $Body)
                $script:Bodies.Add([string]$Body)
                $res = @(@{ AssetId = 'pc-01'; SI_Tier = 1; SI_ServiceType = 'Server'; SI_ServiceName = 'pc-01'; SI_Group = 'g'; SI_Tier_Proofs = @() })
                [pscustomobject]@{ choices = @([pscustomobject]@{ message = [pscustomobject]@{ content = (@{ Results = $res } | ConvertTo-Json -Depth 6 -Compress) } }) }
            }
            $null = Invoke-SIOpenAIClassifyBatch -Items @(@{ AssetId = 'pc-01'; DeviceName = 'pc-01'; OS = 'Windows11' }) -Engine endpoint -Instruction 'classify'
            Should -Invoke Invoke-SIOpenAIChat -Times 1 -Exactly
            $script:Bodies[-1] | Should -Match 'pc-01'
            @(Get-ChildItem -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue).Count | Should -Be 0 -Because 'nothing may be written to the temp folder'
        } finally {
            foreach ($v in $saved.Keys) { [Environment]::SetEnvironmentVariable($v, $saved[$v]) }
            Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
        }
    }

    It 'no shipped script reads either switch (only the retired-settings list names the setting)' {
        $hits = New-Object System.Collections.Generic.List[string]
        foreach ($f in @(Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Include '*.ps1', '*.psm1' -ErrorAction SilentlyContinue)) {
            if ($f.FullName -match '[\\/]tests[\\/]') { continue }
            $i = 0
            foreach ($line in [IO.File]::ReadAllLines($f.FullName)) {
                $i++
                if ($line -notmatch 'SI_DUMP_|SI_DumpAIPayload|si-ai-dumps') { continue }
                if ($line -match "^\`$script:SIRetiredSettings \+= @\('SI_DumpAIPayload'\)$") { continue }
                $hits.Add(('{0}:{1}' -f $f.Name, $i))
            }
        }
        $hits | Should -BeNullOrEmpty
    }

    It 'the settings catalog lists it only as retired, and the container ignores a value left for it' {
        $cat = [IO.File]::ReadAllText((Join-Path (Join-Path $script:SIRoot 'config') 'settings.catalog.locked.json')) | ConvertFrom-Json
        @($cat.settings | Where-Object { $_.name -eq 'SI_DumpAIPayload' }).Count | Should -Be 0
        @($cat.retired) | Should -Contain 'SI_DumpAIPayload'
        . (Join-Path (Join-Path (Join-Path $script:SIRoot 'container') '_shared') 'SI-ContainerConfig.ps1')
        @(Get-SIRetiredSettingNames) | Should -Contain 'SI_DumpAIPayload'
    }
}
