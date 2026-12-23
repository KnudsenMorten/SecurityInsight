#Requires -Version 5.1
<#
    SECURITYINSIGHT -- WHAT A PRINTED OR RECORDED VALUE MAY SHOW (DATA-SI3-040, 2026-12-22).

    ONE rule, used everywhere SecurityInsight's PowerShell prints or records a configuration or audit value:
      a value is shown ONLY when its name is on an ALLOW-list -- a non-secret setting of the shipped settings catalog
      (config\settings.catalog.locked.json) or the caller's own explicit list -- AND the name does not look like a
      secret. Every other value is hidden and shows only its length.
    Callers: launcher\_lib\Initialize-LauncherConfig.ps1 (the config snapshot in logs\), engine\pro-settings\SI-Audit.ps1
    (a job's Before / After on the audit trail), engine\_shared\SI-FirstRun.ps1 (the one-time settings notice),
    engine\_shared\SI-DeviationReport.ps1 (the deviation report's settings). The web app keeps its own C# twin with the
    same rules (pro-management\src\SI.Management.Web\Audit\AuditCore.cs, AuditRedaction).
    The secret-name check below can only HIDE a value, never show one. tests\pester\SIv3-NoNameRedact.Tests.ps1 fails
    on any other name-based "is this a secret" pattern in shipped code.
    PURE (the catalog is read from disk once per path). ASCII only, PS 5.1 and 7, no module.
#>

$script:SIRedactCatalogCache = @{}

function Test-SIRedactSecretName {
    <# PURE. Whether a name looks like it holds a secret. Used only to HIDE: a match never makes a value visible. #>
    param([AllowEmptyString()][AllowNull()][string]$Name)
    if (-not $Name) { return $false }
    if ($Name.StartsWith('__')) { return $true }
    # THE one secret-name check (a literal here, so it holds in whatever scope this file was loaded into). The SAME word
    # list as the web app's AuditRedaction.SecretNamePattern; SIv3-NoNameRedact.Tests.ps1 fails when the two differ.
    # 'token' spares a token LIMIT (Tokens, TokenBudget, TokenLifetime); a licence's request / state settings are not it.
    $Name -match '(?i)(secret|password|passwd|pwd|token(?!s|budget|lifetime)|^otp|otp$|^pin$|code$|credential|api_?key|api-key|accesskey|signature|cookie|^t$|^sig$|cert(ificate)?thumbprint|licen[cs]e(?!request|state)|connectionstring|(account|storage|shared|private|signing|encryption|subscription|client)key|^sas|sas(token|url|uri)$|pfx|certificate|webhook)'
}

function Get-SIRedactCatalog {
    <#
        The shipped settings catalog as name -> $true (not secret) / $false (secret), case-insensitive. -SIRoot defaults to
        the solution root this file ships in (engine\_shared -> root); -Path names the catalog file directly. A missing or
        unreadable catalog is an EMPTY table -- fail closed: nothing is shown because of it. Read once per path.
    #>
    param([string]$SIRoot, [string]$Path)
    if (-not $Path) {
        if (-not $SIRoot) { $SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
        $Path = [System.IO.Path]::Combine($SIRoot, 'config', 'settings.catalog.locked.json')
    }
    if ($null -eq $script:SIRedactCatalogCache) { $script:SIRedactCatalogCache = @{} }
    if ($script:SIRedactCatalogCache.ContainsKey($Path)) { return , $script:SIRedactCatalogCache[$Path] }
    $d = New-Object 'System.Collections.Generic.Dictionary[string,bool]' ([System.StringComparer]::OrdinalIgnoreCase)
    try {
        if (Test-Path -LiteralPath $Path) {
            $doc = [System.IO.File]::ReadAllText($Path) | ConvertFrom-Json
            foreach ($s in @($doc.settings)) { $n = [string]$s.name; if ($n) { $d[$n] = -not [bool]$s.secret } }
        }
    } catch { $d.Clear() }
    $script:SIRedactCatalogCache[$Path] = $d
    , $d
}

function Test-SIRedactClear {
    <#
        PURE. Whether a value may be shown in clear: the name is a non-secret setting of -Catalog (Get-SIRedactCatalog) or
        on the caller's -AllowList, and it does not look like a secret (Test-SIRedactSecretName). Anything else: hidden.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Name, $Catalog, [AllowNull()][AllowEmptyCollection()][string[]]$AllowList)
    if (-not $Name -or (Test-SIRedactSecretName -Name $Name)) { return $false }
    if ($null -ne $Catalog -and $Catalog.ContainsKey($Name) -and $Catalog[$Name]) { return $true }
    if ($AllowList -and ($AllowList -contains $Name)) { return $true }
    $false
}

function Get-SIRedactedText {
    <#
        PURE. What is printed or recorded instead of a hidden value: its length, or how many items a list / table held.
        -Style Log = the config snapshot's '[REDACTED (len=N)]' / '[REDACTED (N items)]'; Trail = the audit trail's
        '(hidden, N chars)' / '(hidden, N values)'.
    #>
    param([AllowNull()]$Value, [ValidateSet('Log', 'Trail')][string]$Style = 'Trail')
    $isDict = $Value -is [System.Collections.IDictionary]
    $isList = -not $isDict -and $null -ne $Value -and $Value -isnot [string] -and ($Value -is [array] -or $Value -is [System.Collections.IList] -or ($Style -eq 'Trail' -and $Value -is [System.Collections.IEnumerable]))
    if ($isDict -or $isList) {
        $n = if ($isDict) { $Value.Count } else { @($Value).Count }
        if ($Style -eq 'Log') { return ('[REDACTED ({0} items)]' -f $n) }
        return ('(hidden, {0} values)' -f $n)
    }
    $len = if ($null -eq $Value) { 0 } elseif ($Value -is [string]) { $Value.Length } else { ([string]$Value).Length }
    if ($Style -eq 'Log') { return ('[REDACTED (len={0})]' -f $len) }
    '(hidden, {0} chars)' -f $len
}
