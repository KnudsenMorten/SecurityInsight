#Requires -Version 7.2
<#
    NO RELEASE SHIPS A .NET PACKAGE WITH A KNOWN SECURITY FINDING (#1723: CVE-2026-80092 in the web app's sign-in library
    was claimed for 3.1.94 and forgotten until 2026-12-19). Runs in the gate of EVERY release (fast-gate.map.json, VERSION): a
    finding can come out without a line of SecurityInsight changing. NuGet's own answer (dotnet list package --vulnerable, the
    packages the packages bring too) for the three projects the images are built from: any finding, of any severity, is red. An
    answer that cannot be read is red too -- "not checked" is never "clean"; run the gate again when NuGet answers.
#>
BeforeAll {
    $script:Src = (Resolve-Path (Join-Path $PSScriptRoot '../../pro-management/src')).Path
    function script:ConvertFrom-PackageFindings([string]$Text) {
        <# PURE. The JSON of dotnet list package --vulnerable -> @{ Read; Why; Findings = @('<package> <version> <severity> <advisory>') } #>
        $i = "$Text".IndexOf('{'); if ($i -lt 0) { return [pscustomobject]@{ Read = $false; Why = 'no JSON in the answer'; Findings = @() } }
        try { $o = "$Text".Substring($i) | ConvertFrom-Json -ErrorAction Stop } catch { return [pscustomobject]@{ Read = $false; Why = $_.Exception.Message; Findings = @() } }
        $bad = @($o.PSObject.Properties['problems'] | ForEach-Object { $_.Value } | Where-Object { $_ -and "$($_.level)" -eq 'error' } | ForEach-Object { "$($_.text)" })
        if ($bad.Count) { return [pscustomobject]@{ Read = $false; Why = ($bad -join '; '); Findings = @() } }
        if (-not @($o.PSObject.Properties['projects'] | ForEach-Object { $_.Value } | Where-Object { $_ }).Count) { return [pscustomobject]@{ Read = $false; Why = 'the answer names no project'; Findings = @() } }
        $f = foreach ($p in @($o.projects)) { foreach ($fw in @($p.PSObject.Properties['frameworks'] | ForEach-Object { $_.Value } | Where-Object { $_ })) {
                foreach ($kind in 'topLevelPackages', 'transitivePackages') { foreach ($k in @($fw.PSObject.Properties[$kind] | ForEach-Object { $_.Value } | Where-Object { $_ })) {
                        foreach ($v in @($k.PSObject.Properties['vulnerabilities'] | ForEach-Object { $_.Value } | Where-Object { $_ })) { '{0} {1} {2} {3}' -f $k.id, $k.resolvedVersion, $v.severity, $v.advisoryurl } } } } }
        [pscustomobject]@{ Read = $true; Why = ''; Findings = @($f | Select-Object -Unique) }
    }
}

Describe 'the packages of the web app and the MCP server have no known security finding' -Tag 'none' {
    It '<_>' -ForEach @('SI.Management.Core', 'SI.Management.Mcp', 'SI.Management.Web') {
        $proj = Join-Path $script:Src "$_/$_.csproj"
        $r = & dotnet restore $proj --nologo 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 0 -Because "the packages could not be restored: $r"
        $t = & dotnet list $proj package --vulnerable --include-transitive --format json 2>&1 | Out-String
        $a = ConvertFrom-PackageFindings $t
        $a.Read | Should -BeTrue -Because "NuGet's findings could not be read ($($a.Why)) -- not checked is never clean"
        $a.Findings | Should -BeNullOrEmpty -Because 'a package with a known finding never ships: move it to the fixed version, rebuild the lock files'
    }
    It 'CONTROL: a finding in a package, or in one it brings, is found; an answer with an error, without a project or without JSON is not "clean"' {
        $j = '{"version":1,"projects":[{"path":"a.csproj","frameworks":[{"framework":"net10.0","topLevelPackages":[{"id":"A","resolvedVersion":"1.0","vulnerabilities":[{"severity":"Moderate","advisoryurl":"u1"}]}],"transitivePackages":[{"id":"B","resolvedVersion":"2.0","vulnerabilities":[{"severity":"High","advisoryurl":"u2"}]}]}]}]}'
        (ConvertFrom-PackageFindings "a line before`n$j").Findings | Should -Be @('A 1.0 Moderate u1', 'B 2.0 High u2')
        $c = ConvertFrom-PackageFindings '{"version":1,"projects":[{"path":"a.csproj"}]}'; $c.Read | Should -BeTrue; $c.Findings | Should -BeNullOrEmpty
        foreach ($x in '', 'error: no network', '{"version":1,"problems":[{"level":"error","text":"unreachable"}],"projects":[{"path":"a"}]}', '{"version":1,"projects":[]}') { (ConvertFrom-PackageFindings $x).Read | Should -BeFalse -Because $x }
    }
    It 'WIRING: the gate of every release runs this suite, and so does a change of a project or its lock file' {
        $m = [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'fast-gate.map.json')) | ConvertFrom-Json
        foreach ($p in 'VERSION', 'pro-management/src/SI.Management.Web/SI.Management.Web.csproj', 'pro-management/src/SI.Management.Mcp/packages.lock.json') {
            @($m.explicit | Where-Object { $p -match $_.pattern -and @($_.suites) -contains 'SIv3-PackageFindings.Tests.ps1' }).Count | Should -BeGreaterThan 0 -Because $p
        }
    }
}
