#Requires -Version 5.1
<#
    3.1.107 (a large install, 3.1.99, 19 Dec): Identity_TooManyGlobalAdmins_Detailed -- advanced hunting answered
    "SyntaxError: PartialQueryEvaluator: Query execution lacks memory resources to complete (80DA0007): Partial query failure:
    Low memory condition" and SecurityInsight called it a QUERY DEFECT ("the query must be fixed, re-running fails
    identically"): no retry, both slices lost. It is Microsoft's side running short of memory -- a service failure: asked again
    in smaller parts (the bucket loop's split), and when it stays, reported as a service failure (platform-5xx), never as a
    query defect. A real syntax / semantic error is still a defect on attempt 1 (working rule 4).
    OFFLINE: pure classifiers only.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-ProfileAugment.ps1')
    . (Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-GraphHunting.ps1')
    . (Join-Path $script:SIRoot 'engine\risk-analysis\_shared\RA-AutoBucketing.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-Telemetry.ps1')
    # the live answer, word for word as the bucket loop logged it
    $script:Live = "Operation returned an invalid status code 'BadRequest' -- SyntaxError: PartialQueryEvaluator: Query execution lacks memory resources to complete (80DA0007): Partial query failure: Low memory condition (E_LOW_MEMORY_CONDITION). (0x80DA0007). Fix syntax errors in your query."
    function script:New-Rec([string]$m) { New-Object System.Management.Automation.ErrorRecord((New-Object System.Exception($m)), 'x', 'NotSpecified', $null) }
}

Describe 'advanced hunting out of memory on Microsoft''s side (80DA0007) is a service failure, never a query defect' -Tag 'none' {
    It 'REPRODUCED -> FIXED: the bucket loop asks it again in smaller parts (Split), not "Defect"' {
        Get-RABucketFailureAction -Err (New-Rec $script:Live) | Should -Be 'Split'
    }
    It 'the hunting layer''s own test: it is one of the recognised platform failures (not thrown as a defect on attempt 1)' {
        $script:Live -match (Get-RAPlatformFailurePrefixPattern) | Should -BeTrue
        'SyntaxError: PartialQueryEvaluator: (80DA0007)' -match (Get-RAPlatformFailurePrefixPattern) | Should -BeTrue
    }
    It 'when it stays, it is reported as a service failure (platform-5xx), never kql-query-defect' {
        Get-SIErrorClass -Message $script:Live | Should -Be 'platform-5xx'
        Get-SIErrorClass -Message ('bucket 1/2: query failed -- ' + $script:Live) | Should -Not -Be 'kql-query-defect'
    }
    It 'NEGATIVE: a real syntax error and a real semantic error are still defects on attempt 1' {
        $syn = "Query could not be parsed at '|' on line [12,4]. Token: '|' SYN0002. Fix syntax errors in your query."
        $sem = 'Query failed: return types are not compatible. Fix semantic errors in your query.'
        Get-RABucketFailureAction -Err (New-Rec $syn) | Should -Be 'Defect'
        Get-RABucketFailureAction -Err (New-Rec $sem) | Should -Be 'Defect'
        Get-SIErrorClass -Message $syn | Should -Be 'kql-query-defect'
        $syn -match (Get-RAPlatformFailurePrefixPattern) | Should -BeFalse
    }
}
