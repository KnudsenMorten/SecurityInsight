#Requires -Version 5.1
<#
    3.1.121 -- two different faults of a report are two requests at Invardia, not one, and a fault of PowerShell itself says
    where it happened. Invardia groups by the words of the text: what stands between two quote marks is left out, numbers and
    paths are the same for all (packages/core/src/fixrequests.ts normaliseError; copied below). What must hold:
      * si-ra-0900 and si-ra-0904, the catch-all codes of a report, are marked generic: they are split by report and text;
      * no single apostrophe in the text SI sends, so nothing after it is lost to the comparison;
      * "Cannot index into a null array" in a report's own code carries the file and the line; a service's answer does not.
    OFFLINE, pure functions.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-TelemetrySend.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-UplinkCauses.ps1')
    . (Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-FaultPlace.ps1')
    $script:Catalogue = @(Get-SIErrorCatalogue)
    # Invardia's comparison, as far as these texts need it
    function script:Compared([string]$Text) {
        $out = New-Object System.Text.StringBuilder; $quote = $null
        foreach ($ch in $Text.ToLowerInvariant().ToCharArray()) {
            if ($quote) { if ($ch -eq $quote) { $quote = $null; [void]$out.Append('<v>') }; continue }
            if ($ch -eq [char]"'" -or $ch -eq [char]'"') { $quote = $ch; continue }
            [void]$out.Append($ch)
        }
        (($out.ToString() -split '\s+' | Where-Object { $_ }) -join ' ') -replace '\d+', '<n>'
    }
    function script:DetailOf([string]$Why, [string]$Report = 'Device_X_Detailed') {
        $f = [pscustomobject]@{ Report = $Report; State = 'Failed'; Why = $Why; Retries = $null }
        $it = @(ConvertTo-SIUplinkReports -Facts @($f) -Catalogue $script:Catalogue -Identified)
        $it.Count | Should -Be 1
        [string]$it[0].Detail
    }
}

Describe 'different faults of one report stay apart' -Tag 'none' {
    It 'two faults nothing recognises: two texts after Invardia''s comparison, the engine''s own words still in them' {
        $a = Compared (DetailOf 'it failed: the first strange thing happened')
        $b = Compared (DetailOf 'it failed: another thing went wrong')
        $a | Should -Not -BeExactly $b
        $a | Should -Match 'first strange thing'
    }
    It 'the same fault again, with other numbers: the same text' {
        Compared (DetailOf 'it failed: strange thing 12 happened') | Should -BeExactly (Compared (DetailOf 'it failed: strange thing 977 happened'))
    }
    It 'an apostrophe inside a word is left out, a quoted name keeps its marks' {
        Join-SIUplinkCauseDetail -Sentence 'R, running its query: x.' -Raw "the report's query failed at 'of' and can't go on" | Should -BeExactly "R, running its query: x. | the reports query failed at 'of' and cant go on"
    }
    It 'CONTROL: with the sentence and the apostrophe of 3.1.120 the two were one' {
        $s = 'device-x-detailed, running its query: the cause was not recognised -- the run''s log has the error. | it failed: '
        Compared ($s + 'the first strange thing happened') | Should -BeExactly (Compared ($s + 'another thing went wrong'))
    }
    It 'the two catch-all codes of a report are marked generic, in both copies' {
        foreach ($p in 'data-model\errors.locked.json', 'pro-management\src\SI.Management.Core\ProData\DataModel\errors.locked.json') {
            $t = [IO.File]::ReadAllText((Join-Path $script:SIRoot $p))
            foreach ($c in 'si-ra-0900', 'si-ra-0904') { $t | Should -Match ('(?s)"code": "' + $c + '"(?:(?!"code":).)*"generic": true') -Because "$c in $p" }
        }
    }
}

Describe 'a fault says where it happened' {
    It 'an index into a null array: the file and the line, no folder' {
        $err = $null; try { $n = $null; $null = $n[0] } catch { $err = $_ }
        Get-RAFaultPlace -ErrorRecord $err | Should -Match '^ \(at SIv3-ReportFaultsApart\.Tests\.ps1:L\d+\)$'
    }
    It 'a line number is never read as an HTTP status' {
        $err = $null; try { $n = $null; $null = $n[0] } catch { $err = $_ }
        Get-RAFaultPlace -ErrorRecord $err | Should -Not -Match '(?<![A-Za-z\d])\d' -Because 'every number starts right after a letter (L67), so none stands on its own'
    }
    It 'a text the engine throws, a service''s answer, nothing: no place' {
        $err = $null; try { throw 'Response status code does not indicate success: 500' } catch { $err = $_ }
        Get-RAFaultPlace -ErrorRecord $err | Should -Be ''
        $err = $null; try { throw (New-Object System.InvalidOperationException('the service said no')) } catch { $err = $_ }
        Get-RAFaultPlace -ErrorRecord $err | Should -Be ''
        Get-RAFaultPlace -ErrorRecord $null | Should -Be ''
    }
    It 'with its place the same words at two places are two requests' {
        $w = 'Cannot index into a null array.'
        Compared (DetailOf "it failed (at A.ps1:L10): $w") | Should -Not -BeExactly (Compared (DetailOf "it failed (at B.ps1:L10): $w"))
    }
    It 'Risk Analysis puts the place in every reason it keeps for a report (<_>)' -ForEach @("query failed' + (Get-RAFaultPlace", 'its query failed{1}: {0}', 'its result could not be read{1}: {0}', 'it failed{1}: {0}', 'result conversion threw{3} -- {2}') {
        $src = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'engine\risk-analysis\Invoke-RiskAnalysis.ps1'))
        $src.Contains($_) | Should -BeTrue
        $src.Contains("_shared/RA-FaultPlace.ps1") | Should -BeTrue
    }
}
