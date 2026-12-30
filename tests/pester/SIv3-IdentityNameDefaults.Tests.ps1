#Requires -Version 5.1
<#
    #1755 (framework NAMING-PROGRAMME-1, IDENTITY-MOVE-1, DOC-NAMES-1) -- THE GUARD: no earlier identity name is a DEFAULT anywhere
    in what SecurityInsight ships. The earlier names (uami-securityinsight, uami-si-management, uami-si-mcp, uami-si-updater,
    uami-securityinsight-tagging) live in ONE declared place -- engine\_shared\SI-InstallNames.ps1 Get-SIInstallOldIdentityNames,
    every line marked OLD-NAME-LIST -- and this guard READS that list. Outside it an earlier name may only appear:
      * in a comment (help, notes: a line comment, a block comment, a C# comment, a sample JSON's "_..." comment key), or
      * in one of the RECOGNITION lists that tell an existing install's identity apart (they never create or pick one):
        the environment report's declared identities, the change journal's labels, the customer trust layer's engine
        pattern, the OpenAI rights' engine test and the approved rights list's oldNames -- and there only names of the
        declared list.
    New installs get the standard names (id-si-<role>); an existing install keeps its own, found by role (its record, the
    identity attached to its app / job, the identity in its resource group).
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
    . (Join-Path $script:SIRoot 'engine\_shared\SI-InstallNames.ps1')
    # Pro parts are named only through the ONE seam (SI-CommunityPayload: the Community edition does not carry them)
    . (Join-Path $script:SIRoot 'engine\_shared\SI-ProParts.ps1')
    $t = Get-SIInstallOldIdentityNames
    $script:Declared = @(foreach ($k in $t.Keys) { @($t[$k]) })
    # an earlier SecurityInsight identity name (not the '<uami-client-id>' placeholders of the samples)
    $script:OldRe = [regex]'uami-(si|securityinsight)[A-Za-z0-9-]*'
    $script:DeclaredFile = 'engine/_shared/SI-InstallNames.ps1'
    # recognition only (brief #1755: "old-name lists used for recognition stay")
    $script:Recognition = @{
        'pro-management/src/SI.Management.Web/EnvReport/DeclaredIdentities.cs'   = ''
        'pro-management/src/SI.Management.Web/ChangeJournal/CommitWho.cs'         = ''
        'setup/_shared/SI-CustomerTrust.ps1'                                       = 'EngineIdentityRe'
        'setup/_shared/SI-OpenAIRights.ps1'                                        = '\$isEngine'
        (Get-SIProPartRelative -Name 'rights.list')                               = '"oldNames"'
    }
    $script:Skip = '^(tests|docs|INTERNAL|' + [regex]::Escape((Get-SIProPartRelative -Name 'release.productinfo')) + '|' + [regex]::Escape((Get-SIProPartRelative -Name 'web.tests')) + ')/|/(bin|obj|node_modules)/'

    function script:Get-SICodeLines([string]$Rel, [string]$Text) {
        # the lines a guard reads as CODE: comments taken out
        if ($Rel -like '*.ps1') {
            $Text = [regex]::Replace($Text, '(?s)<#.*?#>', { param($m) ($m.Value -replace '[^\n]', '') })
            $i = 0
            foreach ($l in ($Text -split "`n")) { $i++; if ($l.TrimStart().StartsWith('#')) { continue }; [pscustomobject]@{ N = $i; Line = $l } }
        } elseif ($Rel -like '*.cs') {
            $i = 0
            foreach ($l in ($Text -split "`n")) { $i++; if ($l.TrimStart().StartsWith('//')) { continue }; [pscustomobject]@{ N = $i; Line = $l } }
        } else {
            $i = 0
            foreach ($l in ($Text -split "`n")) { $i++; if ($l -match '^\s*"_[^"]*"\s*:') { continue }; [pscustomobject]@{ N = $i; Line = $l } }
        }
    }

    $script:Hits = New-Object System.Collections.Generic.List[object]
    foreach ($f in Get-ChildItem -LiteralPath $script:SIRoot -Recurse -File -Include '*.ps1', '*.cs', '*.json') {
        $rel = $f.FullName.Substring($script:SIRoot.Length).TrimStart('\', '/') -replace '\\', '/'
        if ($rel -match $script:Skip) { continue }
        $text = [IO.File]::ReadAllText($f.FullName)
        if (-not $script:OldRe.IsMatch($text)) { continue }
        foreach ($c in @(Get-SICodeLines -Rel $rel -Text $text)) {
            foreach ($m in $script:OldRe.Matches($c.Line)) { $script:Hits.Add([pscustomobject]@{ File = $rel; N = $c.N; Name = $m.Value; Line = $c.Line.Trim() }) }
        }
    }
}

Describe '#1755 the ONE declared old-name list' -Tag 'none' {
    It 'names every earlier identity, by role, and nothing else' {
        @((Get-SIInstallOldIdentityNames).Keys) | Should -Be @('engineIdentity', 'webIdentity', 'mcpIdentity', 'updaterIdentity', 'taggingIdentity')
        $script:Declared | Should -Be @('uami-securityinsight', 'uami-si-management', 'uami-si-mcp', 'uami-si-updater', 'uami-securityinsight-tagging')
        foreach ($n in $script:Declared) { $n | Should -Match '^uami-' }
    }
    It 'every line of the list carries the OLD-NAME-LIST mark; no other line of that file names an earlier identity' {
        foreach ($h in @($script:Hits | Where-Object { $_.File -eq $script:DeclaredFile })) {
            $h.Line | Should -Match 'OLD-NAME-LIST' -Because ("{0}:{1} {2}" -f $h.File, $h.N, $h.Line)
        }
        @($script:Hits | Where-Object { $_.File -eq $script:DeclaredFile }).Count | Should -Be $script:Declared.Count
    }
    It 'the standard names are the defaults of every identity role' {
        $d = Get-SIInstallNameDefaults
        foreach ($r in 'webIdentity', 'mcpIdentity', 'updaterIdentity', 'taggingIdentity') { [string]$d[$r] | Should -Match '^id-si-' }
        foreach ($n in $script:Declared) { @($d.Values) | Should -Not -Contain $n }
    }
}

Describe '#1755 GUARD: no earlier identity name is a default outside the declared list' {
    It 'no shipped script, web app class or configuration names an earlier identity as code (only the declared list and the recognition lists)' {
        $bad = @($script:Hits | Where-Object { $_.File -ne $script:DeclaredFile -and -not $script:Recognition.ContainsKey($_.File) })
        ($bad | ForEach-Object { '{0}:{1} {2}  -- {3}' -f $_.File, $_.N, $_.Name, $_.Line }) -join "`n" | Should -BeNullOrEmpty -Because 'an earlier name is never a default: new installs get id-si-<role>, existing ones are found by role (SI-InstallNames.ps1)'
    }
    It 'a recognition list names only the declared earlier names, on its recognition line' {
        foreach ($h in @($script:Hits | Where-Object { $script:Recognition.ContainsKey($_.File) })) {
            $ok = ($script:Declared -contains $h.Name) -or @($script:Declared | Where-Object { $_.StartsWith($h.Name) }).Count
            $ok | Should -BeTrue -Because ("{0}:{1} names {2}, which the declared list does not hold" -f $h.File, $h.N, $h.Name)
            $mark = $script:Recognition[$h.File]
            if ($mark) { $h.Line | Should -Match $mark -Because ("{0}:{1} is not its recognition line" -f $h.File, $h.N) }
        }
    }
    It 'the customer-facing fix text and the settings default name no earlier identity (the install''s own name is filled in)' {
        $perm = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'config\permissions.locked.json'))
        $perm | Should -Match ([regex]::Escape("-IdentityName <asset tagging's identity>"))
        $cat = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'config\settings.catalog.locked.json')) | ConvertFrom-Json
        $s = @($cat.settings | Where-Object { $_.name -eq 'SI_Bootstrap_TaggingIdentityName' })[0]
        [string]$s.defaultText | Should -Match '^id-si-tagging'
    }
    It 'the scripts that act on an identity resolve it by role when it is not given (no literal default)' {
        $read = { param($r) [IO.File]::ReadAllText((Join-Path $script:SIRoot $r)) }
        (& $read 'Bootstrap-ContainerAppJob.ps1') | Should -Match 'Resolve-SIInstallRoleIdentity -Role taggingIdentity -Given \$TaggingIdentityName'
        (& $read 'setup\Grant-SITaggingDatabase.ps1') | Should -Match 'Resolve-SIInstallRoleIdentity -Role taggingIdentity'
        (& $read 'setup\Grant-SIUpdaterDatabase.ps1') | Should -Match 'Resolve-SIInstallRoleIdentity -Role updaterIdentity'
        (& $read 'setup\Install-SIUpdaterJob.ps1') | Should -Match 'Resolve-SIInstallRoleIdentity -Role updaterIdentity'
        (& $read 'pro-management\deploy\Deploy-SIManagement.ps1') | Should -Match 'Resolve-SIManagementIdentityName'
        (& $read 'pro-management\deploy\Set-SIManagementSignInCredential.ps1') | Should -Match 'Resolve-SIManagementIdentityName -Role webIdentity'
        (& $read 'pro-management\deploy\Test-SIManagementDeployment.ps1') | Should -Match 'Resolve-SIManagementIdentityName -Role webIdentity'
        (& $read 'pro-management\deploy\SI-ManagementSigninFront.ps1') | Should -Match 'Resolve-SIManagementIdentityName -Role webIdentity'
    }
}

Describe '#1755 the support scripts stay ONE self-contained file each: the naming table is embedded where it is loaded' {
    BeforeAll { . (Get-SIProPartPath -Root $script:SIRoot -Name 'release.supportscripts') -DefineOnly }
    It '<Name> embeds engine/_shared/SI-InstallNames.ps1' -ForEach @(
        @{ Name = 'Grant-SIUpdaterDatabase'; Source = 'setup/Grant-SIUpdaterDatabase.ps1' }
        @{ Name = 'New-SIManagementAppRegistration'; Source = 'pro-management/deploy/New-SIManagementAppRegistration.ps1' }
    ) {
        $c = Get-SISupportClosure -SIRoot $script:SIRoot -Source $Source
        @($c.Files) | Should -Contain 'engine/_shared/SI-InstallNames.ps1'
        @($c.Unresolved | Where-Object { $_ -match 'SI-InstallNames' }) | Should -BeNullOrEmpty
    }
}
