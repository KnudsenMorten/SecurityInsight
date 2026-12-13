#Requires -Version 5.1
<#
    SecurityInsight -- framework ACA-WRITE-API-1 (owner 2026-12-06: "fix that for the future"): THE check of every SI ARM
    chokepoint. Its own file (no other code, no state) so EVERY chokepoint loads it unconditionally -- never "only when the
    REST layer happens to be loaded" (review 3.1.91 L-d: a check that is skipped fails open):
      engine\_shared\SI-AzRest.ps1      Invoke-SIAzRestRequest (Invoke-SIArm), Invoke-SIAzRestMethodRest, Invoke-SIRestMethod
      engine\_shared\SI-LogIngest.ps1   Invoke-SILogIngestRequest
      setup\_shared\SI-UpdateRest.ps1   Invoke-SIUpdateRestCall (the updater's seam)
      pro-management (C#)               ArmJobsClient (JobRules.WriteApiVersionOk)
    PowerShell 5.1-compatible; no module.
#>

function Test-SIAcaWriteApiVersion {
    <#
        PURE. A PUT or PATCH of a Microsoft.App job or container app (.../providers/Microsoft.App/jobs/<name> or
        .../containerApps/<name>) must use api-version 2025-01-01 or newer -- older versions neither return nor keep a scale
        rule's identity, so the write silently drops it. '' = allowed, else the reason (the caller refuses BEFORE the call).
        A GET, a POST action (start, stop, listSecrets) and a child resource (authConfigs, revisions) are not a write of the
        job or app. A write of a job or app that names NO api-version is refused too (fail closed; ARM would refuse it anyway).
    #>
    param([AllowEmptyString()][string]$Method, [AllowEmptyString()][string]$Uri)
    if ("$Method".Trim().ToUpperInvariant() -notin 'PUT', 'PATCH') { return '' }
    $path = ("$Uri" -split '\?', 2)[0]
    $kind = [regex]::Match($path, '(?i)/providers/Microsoft\.App/(jobs|containerApps)/[^/]+/?$')
    if (-not $kind.Success) { return '' }
    $v = [regex]::Match("$Uri", '(?i)[?&]api-version=(\d{4}-\d{2}-\d{2})([^&]*)')
    $have = if ($v.Success) { $v.Groups[1].Value + $v.Groups[2].Value } else { '(none)' }
    if ($v.Success -and [string]::CompareOrdinal($v.Groups[1].Value, '2025-01-01') -ge 0) { return '' }
    'a {0} of Microsoft.App/{1} with api-version {2} is refused before the call: every write of a Container Apps job or app uses api-version 2025-01-01 or newer (older versions drop a scale rule''s identity; framework ACA-WRITE-API-1)' -f "$Method".Trim().ToUpperInvariant(), $kind.Groups[1].Value, $have
}
