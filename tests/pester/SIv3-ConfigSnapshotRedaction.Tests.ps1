#Requires -Version 5.1
<#
    THE CONFIG SNAPSHOT SHOWS A VALUE ONLY FOR AN ALLOW-LISTED NAME (DATA-SI3-B020, 2026-12-22).

    Initialize-LauncherConfig writes logs\config-<Engine>-<stamp>-<host>.log with every global a config layer set. It
    hid a value only when the NAME matched a deny-list of secret words, so the licence (SI_License), a storage key, a
    connection string or any free-form customer value was written in clear. Now a value is shown only for a non-secret
    setting of the shipped settings catalog or a fixed sign-in identifier; every other value is hidden and shows its
    length ($null and true/false may show). A secret-looking name stays hidden even on the allow-list. Without a
    readable catalog every value outside the fixed list is hidden.

    Each scenario runs the REAL loader in a CHILD process (its globals never leak into a later suite) and reads the
    snapshot file it wrote.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    $script:Exe    = [Diagnostics.Process]::GetCurrentProcess().Path
    $script:Roots  = New-Object System.Collections.Generic.List[string]

    # Fake values, each built from parts so no literal in this file looks like a credential to a secret scanner.
    $script:Custom = @'
$global:SI_License = 'LICVAL-' + '7Q2W9E4R1T'
$global:SI_StorageKey = 'STKVAL-' + 'Zx81Kq0Pp3'
$global:MyRelay_ConnectionString = 'CSVAL-Server=relay;' + 'Pass' + 'word=Nb73'
$global:Custom_Webhook = 'https://hooks.example.invalid/x?' + 'code=' + 'WHVAL-55aa'
$global:SMTPPassword = 'PWVAL-' + 'q1w2e3'
$global:SI_SPN_CertThumbprint = 'THVAL' + ('0123456789ABCDEF' * 2) + '01'
$global:SI_StorageAccount = 'ststorageshown01'
$global:Custom_Switch = $true
$global:Custom_Empty = $null
'@

    # Runs the loader with -SIRoot as the solution root it is loaded from; returns the snapshot text.
    function script:Invoke-Snapshot {
        param([string]$SIRoot)
        $root = Join-Path ([IO.Path]::GetTempPath()) ('sib020-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $script:Roots.Add($root)
        New-Item -ItemType Directory -Force (Join-Path $root 'config') | Out-Null
        [IO.File]::WriteAllText((Join-Path (Join-Path $root 'config') 'SecurityInsight.custom.ps1'), $script:Custom, [Text.UTF8Encoding]::new($true))
        $engineCustomPath = Join-Path $root 'engine.custom.ps1'
        [IO.File]::WriteAllText($engineCustomPath, '# none', [Text.UTF8Encoding]::new($true))
        $lib = Join-Path (Join-Path (Join-Path $SIRoot 'launcher') '_lib') 'Initialize-LauncherConfig.ps1'
        $dir = Join-Path (Join-Path $SIRoot 'launcher') 'endpoint'
        $cmd = @"
`$ErrorActionPreference = 'Stop'
. '$lib'
Initialize-LauncherConfig -Solution 'SecurityInsight' -Engine 'X' -LauncherDir '$dir' -RepoRoot '$root' -Mode 'community' -CustomConfigPath '$engineCustomPath' *> `$null
"@
        & $script:Exe -NoProfile -NonInteractive -Command $cmd | Out-Null
        $f = @(Get-ChildItem -LiteralPath (Join-Path $root 'logs') -Filter 'config-X-*.log' -File -ErrorAction SilentlyContinue)
        if ($f.Count -ne 1) { throw ("expected one snapshot file, found {0}" -f $f.Count) }
        [IO.File]::ReadAllText($f[0].FullName)
    }

    # The value printed for a name in the alphabetical section.
    function script:Get-ShownValue {
        param([string]$Text, [string]$Name)
        $m = [regex]::Match($Text, ('(?m)^\s+\$global:{0}\s+\[[^\]]*\]\s+= (.*)$' -f [regex]::Escape($Name)))
        if (-not $m.Success) { return $null }
        $m.Groups[1].Value.TrimEnd("`r")
    }

    $script:Snap = Invoke-Snapshot -SIRoot $script:SIRoot
}

AfterAll {
    foreach ($r in $script:Roots) { Remove-Item -Recurse -Force -LiteralPath $r -ErrorAction SilentlyContinue }
}

Describe 'the config snapshot hides every value whose name is not allow-listed (DATA-SI3-B020)' {

    It 'no secret value is written in clear anywhere in the snapshot' {
        foreach ($v in 'LICVAL-7Q2W9E4R1T', 'STKVAL-Zx81Kq0Pp3', 'CSVAL-Server', 'WHVAL-55aa', 'PWVAL-q1w2e3', 'THVAL0123456789') {
            $script:Snap | Should -Not -Match ([regex]::Escape($v)) -Because "$v must never reach the log"
        }
    }

    It 'each hidden name is still listed, with the length of its value' {
        Get-ShownValue $script:Snap 'SI_License'               | Should -Be '[REDACTED (len=17)]'
        Get-ShownValue $script:Snap 'SI_StorageKey'            | Should -Be '[REDACTED (len=17)]'
        Get-ShownValue $script:Snap 'MyRelay_ConnectionString' | Should -Be '[REDACTED (len=32)]'
        Get-ShownValue $script:Snap 'Custom_Webhook'           | Should -Be '[REDACTED (len=47)]'
        Get-ShownValue $script:Snap 'SMTPPassword'             | Should -Be '[REDACTED (len=12)]'
        Get-ShownValue $script:Snap 'SI_SPN_CertThumbprint'    | Should -Be '[REDACTED (len=39)]'
    }

    It 'a non-secret catalog setting still shows its value; true/false and $null show for any name' {
        Get-ShownValue $script:Snap 'SI_StorageAccount' | Should -Be 'ststorageshown01'
        Get-ShownValue $script:Snap 'Custom_Switch'     | Should -Be '$true'
        Get-ShownValue $script:Snap 'Custom_Empty'      | Should -Be '$null'
    }

    It 'the layer trail support and the upgrade check read is unchanged, and the snapshot says what is hidden' {
        $script:Snap | Should -Match 'Layer 4 - SecurityInsight\.custom\s+loaded'
        $script:Snap | Should -Match 'Values are shown only for SecurityInsight''s own non-secret settings'
    }

    It 'without a readable settings catalog every value outside the sign-in identifiers is hidden (fail closed)' {
        $copy = Join-Path ([IO.Path]::GetTempPath()) ('sib020si-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        $script:Roots.Add($copy)
        $l = Join-Path $copy 'launcher'
        New-Item -ItemType Directory -Force $l | Out-Null
        Copy-Item -Recurse -LiteralPath (Join-Path (Join-Path $script:SIRoot 'launcher') '_lib') -Destination (Join-Path $l '_lib')
        Copy-Item -Recurse -LiteralPath (Join-Path (Join-Path $script:SIRoot 'launcher') 'endpoint') -Destination (Join-Path $l 'endpoint')
        # the loader's own helpers (engine\_shared, auth) -- everything but config\, so there is no settings catalog
        New-Item -ItemType Directory -Force (Join-Path $copy 'engine') | Out-Null
        Copy-Item -Recurse -LiteralPath (Join-Path (Join-Path $script:SIRoot 'engine') '_shared') -Destination (Join-Path (Join-Path $copy 'engine') '_shared')
        Copy-Item -Recurse -LiteralPath (Join-Path $script:SIRoot 'auth') -Destination (Join-Path $copy 'auth')
        $t = Invoke-Snapshot -SIRoot $copy
        Get-ShownValue $t 'SI_StorageAccount' | Should -Be '[REDACTED (len=16)]'
        Get-ShownValue $t 'SI_License'        | Should -Be '[REDACTED (len=17)]'
        $t | Should -Not -Match 'LICVAL-7Q2W9E4R1T'
        $t | Should -Match 'The settings list could not be read'
    }
}
