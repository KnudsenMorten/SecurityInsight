#Requires -Version 5.1
<#
    caj-si-updater -- DEFENDER'S SQL VULNERABILITY-ASSESSMENT BASELINE (framework SQL-VA-BASELINE-1 v3; SI #1764), on EVERY
    updater run, in the post-roll block. The design and every decision are in setup\_shared\SI-SqlVaBaseline.ps1 (pure); this
    file only reads and writes:
      READ   the grant record + the live sets the database job wrote (cfg.SqlGrantRecord / cfg.SqlVaLiveSet, the Pro database),
             the install's identities (ARM: the resource group's identities, jobs and apps -- matched by client id), the
             roles the release's rights list gives them (the library's copy), the open support markers of the Pro database now,
             and per product database over ARM (api-version 2025-01-01): the newest scan, its result for VA1258 / VA2108 /
             VA2129, and each check's current baseline.
      WRITE  per check, ONLY the per-rule baseline (PUT / DELETE .../sqlVulnerabilityAssessments/default/baselines/default/
             rules/<check>), each AFTER its audit row (cfg.AuditEvent: sql.va-baseline.record | sql.va-baseline.narrow; no
             audit row = no write), and the updater's own row cfg.InstallState 'SqlVaBaseline' (the hash of what it wrote, so
             a baseline someone else set is left as it is).
    Rights: Contributor on the install resource group (updater.azure.ContributorRg) -- Microsoft.Sql/servers/databases/
    sqlVulnerabilityAssessments/baselines/rules/write|delete|read, .../scans/read, .../scans/scanResults/read. No new right.
    NEVER throws, never fails or holds the run. Log lines name counts and components, never a principal.
#>

function Invoke-SIUpdaterSqlVaBaselineStep {
    <#
        -SIRoot: the folder carrying setup\_shared (the image's /si). -Store: the Pro database (the updater's store).
        -Server: the SQL server's host name. Seams (tests): -Arm { param($Method, $Path, $Body) } (api-version in the path);
        -Lists { param($Kind) } (identities | jobs | apps); -Audit { param($Action, $Outcome, $Text, $Target) } (throws on
        failure); -Now { [datetime] }. Returns @{ Lines[]; Written[] } or $null when the step could not start.
    #>
    param([Parameter(Mandatory)][string]$SIRoot, $Store, [Parameter(Mandatory)][string]$SubscriptionId, [Parameter(Mandatory)][string]$ResourceGroup,
          [string]$Server = '', [string]$Version = '', [scriptblock]$Arm, [scriptblock]$Lists, [scriptblock]$Audit, [scriptblock]$Now = { [datetime]::UtcNow })
    $lines = New-Object System.Collections.Generic.List[string]; $written = New-Object System.Collections.Generic.List[string]
    $say = { param($m) $lines.Add("SQL vulnerability baseline: $m"); try { Write-UpdLog "SQL vulnerability baseline: $m" } catch { } }
    $first = { param($e) (("$($e.Exception.Message)" -split "`n")[0]).Trim() }
    try {
        if (-not $Store -or -not $Store.Invoke) { return $null }
        foreach ($f in 'SI-SqlVaBaseline.ps1', 'SI-DbInitJob.ps1') {
            $p = [IO.Path]::Combine($SIRoot, 'setup', '_shared', $f)
            if (-not (Test-Path -LiteralPath $p)) { & $say ('not checked -- this package does not carry {0}' -f $f); return [pscustomobject]@{ Lines = $lines.ToArray(); Written = @() } }
            . $p
        }
        $n = Get-SISqlVaNames; $dn = Get-SIDbInitNames
        if (-not "$Version".Trim()) { $vf = [IO.Path]::Combine($SIRoot, 'VERSION'); if (Test-Path -LiteralPath $vf) { $Version = ([string](Get-Content -LiteralPath $vf -Raw)).Trim() } }
        $pro = if ($Store.PSObject.Properties['Database'] -and $Store.Database) { [string]$Store.Database } else { $dn.ProDatabase }
        if (-not "$Server".Trim() -and $Store.PSObject.Properties['Server']) { $Server = [string]$Store.Server }
        $srv = ("$Server".Trim() -replace '^tcp:', '' -replace ',\d+$', '').Split('.')[0].ToLowerInvariant()
        if (-not $srv) { & $say 'not checked -- the SQL server is not known to this run'; return [pscustomobject]@{ Lines = $lines.ToArray(); Written = @() } }
        $rows = { param([string]$q, $p) @(& $Store.Invoke $q $(if ($p) { $p } else { @{} }) 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) }
        # ---- the databases the database job recorded (none = it has not run with this release yet: nothing to do) ----
        $dbs = @(@(& $rows (Get-SISqlVaDatabasesSql) $null) | ForEach-Object { [string](Get-SISqlVaProp $_ 'DatabaseName') } | Where-Object { $_ } | Select-Object -Unique)
        if (-not $dbs.Count) { & $say 'nothing recorded yet -- the database setup job records its grants and the live sets at the next update'; return [pscustomobject]@{ Lines = $lines.ToArray(); Written = @() } }
        # ---- the bounds the updater works out itself: the install's identities (by client id) and their roles ----
        if (-not $Arm) { $Arm = { param([string]$Method, [string]$Path, $Body) Invoke-SIUpdaterArm -Method $Method -Path $Path -Body $Body -ApiVersion '2025-01-01' -AllowNotFound:($Method -eq 'GET') } }
        if (-not $Lists) {
            $Lists = {
                param([string]$Kind)
                $prov = switch ($Kind) { 'jobs' { 'Microsoft.App/jobs' } 'apps' { 'Microsoft.App/containerApps' } default { 'Microsoft.ManagedIdentity/userAssignedIdentities' } }
                $api = if ($Kind -eq 'identities') { $dn.MiApi } else { $dn.AppApi }
                @(Invoke-SIUpdaterArm -Path (Get-SIUpdaterRgPath -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup -Provider $prov) -ApiVersion $api -List | Where-Object { $_ })
            }
        }
        $nm = { param($role, $def) $v = ''; if (Get-Command -Name Get-SIInstallName -ErrorAction SilentlyContinue) { try { $v = [string](Get-SIInstallName -Role $role) } catch { $v = '' } }; if ("$v".Trim()) { "$v".Trim() } else { $def } }
        $tagNames = @(); if (Get-Command -Name Get-SIInstallNameCandidates -ErrorAction SilentlyContinue) { try { $tagNames = @(Get-SIInstallNameCandidates -Role taggingIdentity) } catch { $tagNames = @() } }
        $principals = @(Get-SIDbInitPrincipals -Identities @(& $Lists 'identities') -Jobs @(& $Lists 'jobs') -Apps @(& $Lists 'apps') -WebApp @((& $nm 'web' 'ca-si-management')) -McpApp @((& $nm 'mcp' 'ca-si-mcp')) `
                            -UpdaterJob @((& $nm 'updater' 'caj-si-updater')) -TaggingIdentity $tagNames -ByClientIdOnly)
        $ids = @{}; foreach ($p in $principals) { if ($p -and "$($p.clientId)") { $ids[[string]$p.component] = (Get-SIDbInitSid -ClientId ([string]$p.clientId)) } }
        # the roles the release's rights list gives each identity (its copy in the library; two tests hold it equal)
        $tokens = (Get-SISqlVaNames).ComponentRoles
        # ---- the run-wide gate: a support session open NOW in the Pro database (the snapshot's count is checked per database) ----
        $jitNow = -1; try { $jitNow = [int](Get-SISqlVaProp (@(& $rows (Get-SISqlVaJitOpenSql) $null) | Select-Object -First 1) 'JitOpen') } catch { $jitNow = -1 }
        # ---- the updater's own record of what it wrote (a baseline someone else set is left as it is) ----
        $state = ConvertFrom-SISqlVaState -Value ([string](Get-SISqlVaProp (@(& $rows (Get-SISqlVaStateReadSql) $null) | Select-Object -First 1) 'Value'))
        $stateChanged = $false
        if (-not $Audit) {
            $Audit = { param($Action, $Outcome, $Text, $Target)
                if (-not (Get-Command -Name Write-SIUpdaterAuditRow -ErrorAction SilentlyContinue)) { throw 'the audit writer is not loaded' }
                Write-SIUpdaterAuditRow -Store $Store -Action $Action -Outcome $Outcome -Text $Text -Actor 'caj-si-updater (SQL vulnerability baseline)' -Reason 'framework SQL-VA-BASELINE-1: Defender''s SQL vulnerability assessment answered for this install''s own grants' -Target $Target }
        }
        $nowUtc = (& $Now).ToUniversalTime()
        $srvPath = '/subscriptions/{0}/resourceGroups/{1}/providers/Microsoft.Sql/servers/{2}' -f $SubscriptionId, $ResourceGroup, $srv
        $api = 'api-version=' + $n.ArmApi
        foreach ($db in $dbs) {
            try {
                $live = ConvertFrom-SISqlVaLiveSetRows -Rows @(& $rows (Get-SISqlVaLiveSetSql) @{ Db = $db })
                # security review 3.1.113 S6: Defender's baseline matches a row by NAME (principal, role, type), not by SID -- so a
                # baseline the updater wrote is kept only while the live sets behind it are fresh. Live sets not recorded, without a
                # readable time, or older than MaxAgeDays: the baselines the UPDATER owns are DELETED (its audit row first), so the
                # result falls back to findings until the database setup job reads the live sets again; anyone else's is left.
                $staleWhy = ''
                if (-not $live.Read) { $staleWhy = 'no live sets are recorded' }
                else { $ag = $null; try { $ag = ($nowUtc - ([datetime]$live.ReadUtc)).TotalDays } catch { $ag = $null }
                       if ($null -eq $ag) { $staleWhy = 'the live sets carry no readable time' } elseif ($ag -gt $n.MaxAgeDays) { $staleWhy = ('the live sets are {0:N0} days old (more than {1})' -f $ag, $n.MaxAgeDays) } }
                if ($staleWhy) {
                    $va0 = '{0}/databases/{1}/sqlVulnerabilityAssessments/default' -f $srvPath, $db
                    $removed = 0
                    foreach ($check in $n.Checks) {
                        $key = '{0}|{1}' -f $db, $check
                        if (-not $state.ContainsKey($key)) { continue }
                        try {
                            $base = @(); $b = $null
                            try { $b = & $Arm 'GET' "$va0/baselines/default/rules/$check`?$api" $null } catch { if ("$($_.Exception.Message)" -match 'NoRuleBaseline|No SQL vulnerability assessment baseline was found|HTTP 404') { $b = $null } else { throw } }
                            if ($b -and $b.properties) { $base = @(ConvertTo-SISqlVaRows -Rows $b.properties.results) }
                            if (-not $base.Count) { $state.Remove($key); $stateChanged = $true; continue }
                            if ($state[$key] -ne (Get-SISqlVaRowsHash -Rows $base)) { continue }   # changed since: someone else's now -- left as it is
                            $text = ('{0} {1}: the updater''s own baseline ({2} row(s)) removed -- {3}; Defender''s baseline matches by name, not by SID, so it is kept only while the live sets are fresh; the findings show again until the database setup job reads the live sets again (release {4})' -f $db, $check, $base.Count, $staleWhy, $Version)
                            try { & $Audit 'sql.va-baseline.narrow' 'ok' $text ('{0} {1}' -f $db, $check) }
                            catch { & $say ('WARNING: {0} {1}: not removed -- its audit row could not be written ({2})' -f $db, $check, (& $first $_)); continue }
                            $null = & $Arm 'DELETE' "$va0/baselines/default/rules/$check`?$api" $null
                            $state.Remove($key); $stateChanged = $true; $written.Add($key); $removed++
                            & $say ('{0} {1}: removed -- {2}; the findings show again until the live sets are read again' -f $db, $check, $staleWhy)
                        } catch { & $say ('WARNING: {0} {1}: the updater''s own baseline could not be removed ({2}) -- the next run tries again' -f $db, $check, (& $first $_)) }
                    }
                    if (-not $removed) { & $say ('{0}: {1} -- nothing recorded' -f $db, $staleWhy) }
                    continue
                }
                $exp = Get-SISqlVaExpectedSet -Record @(& $rows (Get-SISqlVaActiveSql) @{ Db = $db }) -Identities $ids -RoleTokens $tokens -Scopes @(Get-SISqlVaScopes -Database $db -ProDatabase $pro -LedgerDatabase $dn.LedgerDatabase) -IsPro ($db -ieq $pro)
                if ($exp.Ignored) { & $say ('WARNING: {0}: {1} grant record row(s) are outside this install''s identities, the rights list or the product''s signers -- never expected' -f $db, $exp.Ignored) }
                $blocked = ''
                $age = $null; try { $age = ($nowUtc - ([datetime]$live.ReadUtc)).TotalDays } catch { $age = $null }
                if ($null -eq $age) { $blocked = 'the live sets carry no readable time' }
                elseif ($age -gt $n.MaxAgeDays) { $blocked = ('the live sets are {0:N0} days old (more than {1}) -- the next update reads them again' -f $age, $n.MaxAgeDays) }
                elseif ($live.JitOpen -ne 0 -or $jitNow -ne 0) { $blocked = 'a support session is open (or its state was not read) -- nothing recorded; the next run tries again' }
                $va = '{0}/databases/{1}/sqlVulnerabilityAssessments/default' -f $srvPath, $db
                $scanId = ''; $scanOk = $false
                try {
                    $sc = & $Arm 'GET' "$va/scans?$api" $null
                    $list = @(if ($sc -and $sc.PSObject.Properties['value']) { @($sc.value) } else { @() }) | Where-Object { $_ }
                    $newest = @($list | Sort-Object -Property @{ Expression = { try { [datetime]$_.properties.startTime } catch { [datetime]::MinValue } } } -Descending)[0]
                    if ($newest) { $scanId = if ("$($newest.properties.scanId)".Trim()) { "$($newest.properties.scanId)".Trim() } else { "$($newest.name)".Trim() }; $scanOk = [bool]$scanId }
                } catch { & $say ('{0}: the vulnerability assessment scans were not read ({1}) -- nothing recorded (Defender for SQL''s express assessment off here?)' -f $db, (& $first $_)) }
                if (-not $scanOk -and -not $blocked) { $blocked = 'no vulnerability assessment scan to compare with' }
                foreach ($check in $n.Checks) {
                    try {
                        $sr = $null
                        if ($scanOk) { try { $r = & $Arm 'GET' "$va/scans/$scanId/scanResults/$check`?$api" $null; if ($r) { $sr = $r.properties } } catch { $sr = $null } }
                        $base = @(); $baseRead = $true
                        try { $b = & $Arm 'GET' "$va/baselines/default/rules/$check`?$api" $null; if ($b -and $b.properties) { $base = @(ConvertTo-SISqlVaRows -Rows $b.properties.results) } }
                        catch { if ("$($_.Exception.Message)" -match 'NoRuleBaseline|No SQL vulnerability assessment baseline was found|HTTP 404') { $base = @() } else { $baseRead = $false; & $say ('{0} {1}: its baseline was not read ({2}) -- nothing written' -f $db, $check, (& $first $_)) } }
                        if (-not $baseRead) { continue }
                        $key = '{0}|{1}' -f $db, $check
                        $owned = (-not $base.Count) -or ($state.ContainsKey($key) -and $state[$key] -eq (Get-SISqlVaRowsHash -Rows $base))
                        $d = Get-SISqlVaCheckDecision -Check $check -ScanResult $sr -Baseline $base -Live $live -Expected $exp -Blocked $blocked -Owned $owned
                        if ($d.Action -eq 'none') { & $say ('{0} {1}: nothing written -- {2}' -f $db, $check, $d.Reason); continue }
                        $action = if ($d.Action -eq 'record') { 'sql.va-baseline.record' } else { 'sql.va-baseline.narrow' }
                        $text = Get-SISqlVaAuditText -Database $db -Decision $d -Expected $exp -Version $Version -ScanId $scanId
                        try { & $Audit $action 'ok' $text ('{0} {1}' -f $db, $check) }
                        catch { & $say ('WARNING: {0} {1}: not written -- its audit row could not be written ({2})' -f $db, $check, (& $first $_)); continue }
                        try {
                            if ($d.Action -eq 'delete') { $null = & $Arm 'DELETE' "$va/baselines/default/rules/$check`?$api" $null; $state.Remove($key) }
                            else { $null = & $Arm 'PUT' "$va/baselines/default/rules/$check`?$api" (ConvertTo-SISqlVaBaselineBody -Rows $d.Rows); $state[$key] = Get-SISqlVaRowsHash -Rows $d.Rows }
                            $stateChanged = $true; $written.Add($key)
                            & $say ('{0} {1}: {2} -- {3}' -f $db, $check, $(switch ($d.Action) { 'record' { 'recorded' } 'narrow' { 'narrowed' } default { 'removed' } }), $d.Reason)
                        } catch {
                            & $say ('WARNING: {0} {1}: the baseline write was refused ({2}) -- the next run tries again' -f $db, $check, (& $first $_))
                            try { & $Audit $action 'error' ('{0} -- refused: {1}' -f $text, (& $first $_)) ('{0} {1}' -f $db, $check) } catch { }
                        }
                    } catch { & $say ('WARNING: {0} {1}: not checked ({2})' -f $db, $check, (& $first $_)) }
                }
            } catch { & $say ('WARNING: {0}: not checked ({1}) -- the next run tries again' -f $db, (& $first $_)) }
        }
        if ($stateChanged) {
            $o = [ordered]@{}; foreach ($k in @($state.Keys | Sort-Object)) { $o[$k] = $state[$k] }
            try { $null = & $Store.Invoke (Get-SISqlVaStateWriteSql) @{ Value = (ConvertTo-Json -InputObject $o -Compress); Version = $(if ($Version) { $Version.Substring(0, [Math]::Min(32, $Version.Length)) } else { $null }); By = 'caj-si-updater' } 'nonquery' }
            catch { & $say ('WARNING: what was written could not be noted ({0}) -- the next run treats those baselines as someone else''s and leaves them' -f (& $first $_)) }
        }
    } catch { & $say ('WARNING: not checked ({0}) -- the next run tries again' -f (& $first $_)) }
    [pscustomobject]@{ Lines = $lines.ToArray(); Written = $written.ToArray() }
}
