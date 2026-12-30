#Requires -Version 5.1
<#
    #1764 -- framework SQL-VA-BASELINE-1 v3: DEFENDER'S SQL VULNERABILITY-ASSESSMENT ROWS ANSWERED BY A PER-INSTALL BASELINE
    (setup\_shared\SI-SqlVaBaseline.ps1, container\updater\_shared\SI-UpdaterSqlVaBaseline.ps1, the database job's step in
    setup\_shared\SI-DbInitJob.ps1). Pure + seams; no database, no Azure.
      * the copies of the support / grant signer names equal their sources; the schema block in si-pro-settings.sql is the
        builder's word for word and additive; the rights list carries the five ARM actions; the audit actions are listed;
      * the grant record: only what the run granted AND the catalog shows; a removed one marked removed; an earlier release's
        that is still there stays (never a copy of the catalog);
      * the expected set: only record rows inside the bounds (install identity by SID, the rights list's roles, the product's
        signer on all its procedures) -- a forged row never widens it;
      * the decision: an exact three-way match records the scan's own rows; an extra db_owner, a Support session, a stale or
        missing live set, a scan row that is no live entry record NOTHING; a baseline row no longer expected is narrowed out;
        a baseline someone else set is left as it is;
      * the updater step: audit row BEFORE the write (no row = no write), the per-rule PUT at api-version 2025-01-01, never
        throws on an ARM refusal, nothing at a Community install without Defender, no principal name in a line;
      * the wiring: the database job runs the record step, the updater runs the baseline step.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-DbInitJob.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-SqlVaBaseline.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'engine', '_shared', 'SI-SchemaGate.ps1'))
    . ([IO.Path]::Combine($script:SIRoot, 'container', 'updater', '_shared', 'SI-UpdaterSqlVaBaseline.ps1'))

    $script:UpdCid = '0a1b2c3d-0000-4000-8000-0000000000a1'
    $script:EngCid = '0a1b2c3d-0000-4000-8000-0000000000e1'
    $script:UpdSid = ConvertTo-SISqlVaHex (Get-SIDbInitSid -ClientId $script:UpdCid)
    $script:EngSid = ConvertTo-SISqlVaHex (Get-SIDbInitSid -ClientId $script:EngCid)
    $script:SigSid = '0x01060000000000090100000011223344556677889900AABBCCDDEEFF00112233'
    $script:SigTp = '0xA1B2C3D4E5F60718293A4B5C6D7E8F9001122334'
    $script:SigName = 'si_support_signer_20991231000000000'
    $script:Procs = @('cfg.supportgrantclose', 'cfg.supportgrantopen', 'cfg.supportgrantstatus', 'cfg.supportgrantsweep')
    # the library's copy of the rights list's roles (SIv3-IdentityRightsList holds it equal to the list, which this edition's payload does not carry)
    $script:Tokens = (Get-SISqlVaNames).ComponentRoles

    # the live set of a Pro database as the database job reads it (the shape of ConvertFrom-SISqlVaLiveRows)
    function script:New-Live([switch]$ExtraOwner, [switch]$NoSecAdmin) {
        $m = New-Object System.Collections.Generic.List[object]
        $m.Add([pscustomobject]@{ Role = 'db_ddladmin'; Name = 'id-si-updater'; Sid = $script:UpdSid; Type = 'E' })
        if (-not $NoSecAdmin) { $m.Add([pscustomobject]@{ Role = 'db_securityadmin'; Name = 'id-si-updater'; Sid = $script:UpdSid; Type = 'E' }) }
        $m.Add([pscustomobject]@{ Role = 'db_owner'; Name = $script:SigName; Sid = $script:SigSid; Type = 'C' })
        if ($ExtraOwner) { $m.Add([pscustomobject]@{ Role = 'db_owner'; Name = 'someone-else'; Sid = '0x00AA'; Type = 'E' }) }
        $s = @($script:Procs | ForEach-Object { [pscustomobject]@{ Module = $_; ModuleName = $_; Name = $script:SigName; Sid = $script:SigSid; Type = 'C'; Signer = $script:SigName; Thumbprint = $script:SigTp; Sha = '0xAB'; KeyRemoved = $true } })
        [pscustomobject]@{ Read = $true; ReadUtc = [datetime]::UtcNow.AddHours(-2); JitOpen = 0; Members = $m.ToArray(); Signatures = $s }
    }
    # the record rows the database job wrote (the shape of Get-SISqlVaActiveSql's rows)
    function script:New-Record([switch]$NoSecAdmin) {
        $r = New-Object System.Collections.Generic.List[object]
        $i = 1
        $r.Add(@{ RecordId = $i++; Kind = 'role'; Component = 'updater'; PrincipalName = 'id-si-updater'; PrincipalSid = $script:UpdSid; PrincipalType = 'E'; RoleName = 'db_ddladmin' })
        if (-not $NoSecAdmin) { $r.Add(@{ RecordId = $i++; Kind = 'role'; Component = 'updater'; PrincipalName = 'id-si-updater'; PrincipalSid = $script:UpdSid; PrincipalType = 'E'; RoleName = 'db_securityadmin' }) }
        $r.Add(@{ RecordId = $i++; Kind = 'role'; Component = 'support-signer'; PrincipalName = $script:SigName; PrincipalSid = $script:SigSid; PrincipalType = 'C'; RoleName = 'db_owner'; CertThumbprint = $script:SigTp })
        foreach ($p in $script:Procs) { $r.Add(@{ RecordId = $i++; Kind = 'signature'; Component = 'support-signer'; PrincipalName = $script:SigName; PrincipalSid = $script:SigSid; PrincipalType = 'C'; ModuleName = $p; CertThumbprint = $script:SigTp; ModuleSha = '0xAB' }) }
        $r.ToArray()
    }
    function script:New-Expected([object[]]$Record = (New-Record)) {
        Get-SISqlVaExpectedSet -Record $Record -Identities @{ updater = $script:UpdSid; engine = $script:EngSid } -RoleTokens $script:Tokens -Scopes @('sqldb-si-pro') -IsPro $true
    }
    # Defender's scan results (the rows and columns as read at the internal install 2026-12-23; names and thumbprints made up)
    function script:New-Scan([string]$Check, [switch]$ExtraOwner, [switch]$NoSecAdmin) {
        $cols = (Get-SISqlVaNames).Columns[$Check]
        $rows = New-Object System.Collections.Generic.List[object]
        switch ($Check) {
            'VA1258' { $rows.Add([string[]]@($script:SigName)); if ($ExtraOwner) { $rows.Add([string[]]@('someone-else')) } }
            'VA2108' {
                $rows.Add([string[]]@('id-si-updater', 'db_ddladmin', 'EXTERNAL_USER', 'EXTERNAL'))
                if (-not $NoSecAdmin) { $rows.Add([string[]]@('id-si-updater', 'db_securityadmin', 'EXTERNAL_USER', 'EXTERNAL')) }
                $rows.Add([string[]]@($script:SigName, 'db_owner', 'CERTIFICATE_MAPPED_USER', 'NONE'))
                if ($ExtraOwner) { $rows.Add([string[]]@('someone-else', 'db_owner', 'EXTERNAL_USER', 'EXTERNAL')) }
            }
            'VA2129' { foreach ($pr in $script:Procs) { $p = $pr -split '\.'; $rows.Add([string[]]@(('[{0}].[{1}]' -f $p[0], ($p[1] -replace '^supportgrant', 'SupportGrant')), $script:SigName, $script:SigName, $script:SigTp.ToLowerInvariant(), '12/23/2026 7:20:39 PM', 'CERTIFICATE')) } }
        }
        [pscustomobject]@{ queryResults = $rows.ToArray(); ruleMetadata = [pscustomobject]@{ queryCheck = [pscustomobject]@{ columnNames = @($cols) } } }
    }
}

Describe 'SQL-VA-BASELINE-1: the copies, the schema block, the roles bound, the audit actions' -Tag 'none' {
    It 'the signer names and procedures are the support grant''s and the grant procedure''s own (copies the updater image carries)' {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'pro-settings', 'SI-SupportGrantSql.ps1'))
        $c = Get-SISupportGrantContract
        $n = Get-SISqlVaNames
        @($n.SupportProcedures) | Should -Be @($c.Procedures)
        $n.SupportSignerPrefix | Should -Be $c.SignerPrefix
        $gp = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'engine', 'pro-settings', 'SI-GrantProcedure.ps1'))
        $gp | Should -Match ("\`$script:SIGrantSignerPrefix = '{0}'" -f $n.GrantSignerPrefix)
        $gp | Should -Match 'ADD SIGNATURE TO cfg\.ApplyComponentGrants'
        @($n.GrantProcedures) | Should -Be @('cfg.ApplyComponentGrants')
    }
    It 'sql\si-pro-settings.sql carries the block word for word, inside its markers, and it is additive' {
        $f = ([IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'sql', 'si-pro-settings.sql'))) -replace "`r`n", "`n"
        $f.Contains(((Get-SISqlVaSchemaFileBlock) -replace "`r`n", "`n")) | Should -BeTrue
        (Test-SISchemaIsAdditive -Sql (Get-SISqlVaSchemaSql)).IsAdditive | Should -BeTrue
        Get-SISqlVaSchemaSql | Should -Match 'IF OBJECT_ID\(N''cfg\.SqlGrantRecord''\) IS NULL'
        Get-SISqlVaSchemaSql | Should -Match 'IS_ROLEMEMBER\(N''''db_owner''''\), 0\) = 1 RETURN'
    }
    It 'V15: the library''s role bound is exactly what the updater''s grant SQL gives (both modes); no other component holds a VA2108 role' {
        @($script:Tokens.Keys) | Should -Be @('updater')
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'pro-settings', 'SI-ProSchema.ps1'))
        $rr = Get-SISqlVaRecordRoles
        $off = @([regex]::Matches((Get-SIUpdaterDatabaseAccessSql -UserName 'u' -ClientId $script:UpdCid), 'ALTER ROLE (\w+) ADD') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $rr -contains $_ } | Sort-Object -Unique)
        $on = @([regex]::Matches((Get-SIUpdaterDatabaseAccessSql -UserName 'u' -ClientId $script:UpdCid -NoSecurityAdmin), 'ALTER ROLE (\w+) ADD') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $rr -contains $_ } | Sort-Object -Unique)
        $off | Should -Be @($script:Tokens['updater']['sqldb-si-pro'] | Sort-Object)
        $on | Should -Be @('db_ddladmin')
    }
    It 'the two audit actions are on the closed list (job)' {
        $a = (Get-Content -LiteralPath ([IO.Path]::Combine($script:SIRoot, 'config', 'audit-actions.locked.json')) -Raw | ConvertFrom-Json).actions
        foreach ($x in 'sql.va-baseline.record', 'sql.va-baseline.narrow') { @($a | Where-Object { $_.action -eq $x -and $_.source -eq 'job' }).Count | Should -Be 1 -Because $x }
    }
}

Describe 'SQL-VA-BASELINE-1: the grant record (the database job)' {
    It 'granted = what the run gave AND the catalog shows: the updater''s VA2108 roles, the support signer in db_owner + its 4 signatures; never db_datareader' {
        $expect = @([pscustomobject]@{ Database = 'sqldb-si-pro'; Component = 'updater'; Name = 'id-si-updater'; ClientId = $script:UpdCid; Roles = @('db_datareader', 'db_datawriter', 'db_ddladmin', 'db_securityadmin') })
        $users = @{ $script:UpdCid = [pscustomobject]@{ Name = 'id-si-updater'; Roles = @('db_datareader', 'db_datawriter', 'db_ddladmin', 'db_securityadmin') } }
        $g = @(Get-SISqlVaGrantedItems -Database 'sqldb-si-pro' -Expect $expect -Users $users -Live (New-Live) -SupportSigned $true)
        @($g | Where-Object { $_.Kind -eq 'role' -and $_.Component -eq 'updater' } | ForEach-Object Role | Sort-Object) | Should -Be @('db_ddladmin', 'db_securityadmin')
        @($g | Where-Object { $_.Kind -eq 'role' -and $_.Component -eq 'support-signer' }).Count | Should -Be 1
        @($g | Where-Object { $_.Kind -eq 'signature' }).Count | Should -Be 4
        # not signed by this run = no signer rows
        @(Get-SISqlVaGrantedItems -Database 'sqldb-si-pro' -Expect $expect -Users $users -Live (New-Live) -SupportSigned $false | Where-Object { $_.Component -eq 'support-signer' }).Count | Should -Be 0
        # the catalog does not show it (the read-back says so, the live read not) = not granted
        @(Get-SISqlVaGrantedItems -Database 'sqldb-si-pro' -Expect $expect -Users $users -Live (New-Live -NoSecAdmin) | Where-Object { $_.Role -eq 'db_securityadmin' }).Count | Should -Be 0
    }
    It 'a signer with its private key, or one procedure signed by another certificate: no signer rows at all' {
        $l = New-Live; $l.Signatures[0].KeyRemoved = $false
        @(Get-SISqlVaGrantedItems -Database 'sqldb-si-pro' -Live $l -SupportSigned $true).Count | Should -Be 0
        $l = New-Live; $l.Signatures[1].Thumbprint = '0xDEAD'
        @(Get-SISqlVaGrantedItems -Database 'sqldb-si-pro' -Live $l -SupportSigned $true).Count | Should -Be 0
    }
    It 'the change: a new grant is added; a row the catalog no longer shows is marked removed; an earlier grant still there STAYS; nothing from the catalog alone' {
        $active = @(New-Record)
        $g = @([pscustomobject]@{ Kind = 'role'; Component = 'updater'; Name = 'id-si-updater'; Sid = $script:UpdSid; Type = 'E'; Role = 'db_ddladmin'; Module = $null; Thumbprint = $null; Sha = $null })
        # db_securityadmin was taken away (signed grants on): its row is revoked; the signer's rows (not granted this run, still there) stay
        $ch = Get-SISqlVaRecordChange -Granted $g -Active $active -Live (New-Live -NoSecAdmin)
        @($ch.Revoke) | Should -Be @(2)
        @($ch.Insert).Count | Should -Be 0
        # an empty record + a run that granted nothing: the extra db_owner in the catalog is NEVER recorded
        $ch2 = Get-SISqlVaRecordChange -Granted @() -Active @() -Live (New-Live -ExtraOwner)
        @($ch2.Insert).Count | Should -Be 0
        # a new install: everything granted is added, once
        $ch3 = Get-SISqlVaRecordChange -Granted @($g + $g) -Active @() -Live (New-Live)
        @($ch3.Insert).Count | Should -Be 1
    }
    It 'the record step: tables not there yet = a line and nothing written; else one write per database with the record, the revokes and the live set' {
        $calls = New-Object System.Collections.Generic.List[object]
        $ready = 0
        $sql = { param($Database, $Query, $Params, $Mode) $calls.Add([pscustomobject]@{ Db = $Database; Q = $Query; P = $Params; M = $Mode })
            if ($Query -match 'AS Ready') { return , @(@{ Ready = $ready }) }
            if ($Query -match "N'member' AS Kind") { return , @(@{ Kind = 'member'; RoleName = 'db_ddladmin'; PrincipalName = 'id-si-updater'; PrincipalSid = $script:UpdSid; PrincipalType = 'E' }) }
            if ($Query -match 'AS JitOpen') { return , @(@{ JitOpen = 0 }) }
            , @() }
        $r = Invoke-SISqlVaRecordStep -Sql $sql -ProDatabase 'sqldb-si-pro' -Databases @('sqldb-si-identity') -GrantedOf { param($d, $l) @() } -Release '3.1.114' -Run 'r1'
        ($r.Lines -join "`n") | Should -Match 'its tables are not in the Pro database yet'
        @($calls | Where-Object M -eq 'nonquery').Count | Should -Be 0
        $calls.Clear(); $ready = 1
        $r = Invoke-SISqlVaRecordStep -Sql $sql -ProDatabase 'sqldb-si-pro' -Databases @('sqldb-si-identity', 'sqldb-si-pro') -GrantedOf { param($d, $l) @() } -Release '3.1.114' -Run 'r1' -UpdaterUser 'id-si-updater'
        @($r.Databases) | Should -Be @('sqldb-si-pro', 'sqldb-si-identity')
        $w = @($calls | Where-Object { $_.M -eq 'nonquery' -and $_.Q -match 'INSERT cfg\.SqlGrantRecord' })
        $w.Count | Should -Be 2
        @($w | ForEach-Object { $_.Db } | Select-Object -Unique) | Should -Be @('sqldb-si-pro') -Because 'every write goes to the Pro database'
        $w[1].P.Db | Should -Be 'sqldb-si-identity'
        ($w[0].P.Live | ConvertFrom-Json)[0].Kind | Should -Be 'read'
        @($calls | Where-Object { $_.Q -match 'DENY INSERT, UPDATE, DELETE ON OBJECT::cfg\.SqlGrantRecord TO \[id-si-updater\]' }).Count | Should -Be 1
    }
    It '3.1.121 a signer from before the record: recorded only when proven the product''s own' {
        $texts = @{}; foreach ($p in (Get-SISqlVaNames).SupportProcedures) { $texts[$p] = @('0xCD', '0xAB') }   # this release's text and an earlier one
        $p = Get-SISqlVaProvenSupportSigner -Live (New-Live) -JitOpen 0 -Texts $texts
        @($p.Items | ForEach-Object Kind | Sort-Object) | Should -Be @('role', 'signature', 'signature', 'signature', 'signature')
        $p.Why | Should -Be ''
        # each condition alone stops it, and says why
        $no = { param($l, $j, $why) $x = Get-SISqlVaProvenSupportSigner -Live $l -JitOpen $j -Texts $texts; @($x.Items).Count | Should -Be 0 -Because $why; $x.Why | Should -Match $why }
        & $no (New-Live -ExtraOwner) 0 'db_owner has another member'
        & $no (New-Live) 2 'a support session is open'
        & $no (New-Live) -1 'was not read'
        $l = New-Live; $l.Signatures[2].Sha = '0xEE'; & $no $l 0 'is not one SecurityInsight released'
        $l = New-Live; $l.Signatures[2].Sha = ''; & $no $l 0 'is not one SecurityInsight released'
        $l = New-Live; $l.Signatures[0].KeyRemoved = $false; & $no $l 0 'not all signed by one certificate'
        $l = New-Live; $l.Signatures[1].Thumbprint = '0xDEAD'; & $no $l 0 'not all signed by one certificate'
        $l = New-Live; $l.Signatures = @($l.Signatures | Select-Object -First 3); & $no $l 0 'not all signed by one certificate'
        $l = New-Live; $l.Members = @($l.Members | Where-Object Role -ne 'db_owner'); & $no $l 0 'not all signed by one certificate'
        $l = New-Live; $x = $l.Signatures[0].PSObject.Copy(); $x.Module = 'cfg.other'; $l.Signatures = @($l.Signatures) + $x; & $no $l 0 'signs something else'
        # no product signer in the database at all (or another product's): nothing to record, nothing to say
        $l = New-Live; foreach ($s in $l.Signatures) { $s.Signer = 'my_signer_1' }
        $x = Get-SISqlVaProvenSupportSigner -Live $l -JitOpen 0 -Texts $texts
        @($x.Items).Count | Should -Be 0; $x.Why | Should -Be ''
    }
    It '3.1.121 the texts that count as released are this release''s and the contract''s earlier ones, for all four procedures' {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'pro-settings', 'SI-SupportGrantSql.ps1'))
        $t = Get-SISupportGrantReleasedSha256
        @($t.Keys | Sort-Object) | Should -Be @((Get-SISqlVaNames).SupportProcedures | Sort-Object)
        foreach ($n in 'Open', 'Close', 'Sweep', 'Status') {
            $old = @(@((Get-SISupportGrantContract).Earlier[$n]) | Where-Object { $_ })
            @($t["cfg.SupportGrant$n"]) | Should -Be @(@(Get-SISupportGrantProcedureSha256 -Name $n) + $old)
        }
    }
    It '3.1.121 the grant procedure''s signer: every update where the procedure is installed plans its sign step, so it is recorded' {
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'pro-settings', 'SI-GrantProcedure.ps1'))
        . ([IO.Path]::Combine($script:SIRoot, 'engine', 'pro-settings', 'SI-ProSchema.ps1'))
        $in = [pscustomobject]@{ Database = 'sqldb-si-pro'; LedgerDatabase = ''; EngineRoleOnly = $false; SignedGrants = $false; Support = $null; Steps = ''
            Principals = @([pscustomobject]@{ Component = 'engine'; Name = 'id-si-engine'; ClientId = $script:EngCid }, [pscustomobject]@{ Component = 'updater'; Name = 'id-si-updater'; ClientId = $script:UpdCid }) }
        @((Get-SIDbInitPlan -DbInput $in -ProcedureInstalled $true).Batches | ForEach-Object Step) | Should -Contain 'procedure-sign'
        $off = @((Get-SIDbInitPlan -DbInput $in -ProcedureInstalled $false).Batches | ForEach-Object Step)
        $off | Should -Not -Contain 'procedure-sign'
        @($off | Where-Object { $_ -like 'support-grant-*' }).Count | Should -Be 0 -Because 'an update plans no support step: the reason the support signer needs the proof'
        $gs = 'si_grant_signer_1'
        $l = [pscustomobject]@{ Members = @(); Signatures = @([pscustomobject]@{ Module = 'cfg.applycomponentgrants'; ModuleName = 'x'; Name = $gs; Sid = '0x01'; Type = 'C'; Signer = $gs; Thumbprint = '0x02'; Sha = '0x03'; KeyRemoved = $true }) }
        @(Get-SISqlVaGrantedItems -Database 'sqldb-si-pro' -Live $l -GrantSigned $true | ForEach-Object Component) | Should -Be @('grant-signer')
    }
    It 'the record step never fails the job: a refused write is a warning line' {
        $sql = { param($Database, $Query, $Params, $Mode) if ($Query -match 'AS Ready') { return , @(@{ Ready = 1 }) }; if ($Mode -eq 'nonquery' -and $Query -match 'INSERT cfg\.SqlGrantRecord') { throw 'refused (fake)' }; , @() }
        $r = Invoke-SISqlVaRecordStep -Sql $sql -ProDatabase 'sqldb-si-pro' -GrantedOf { param($d, $l) @() }
        ($r.Lines -join "`n") | Should -Match 'WARNING: SQL grant record: sqldb-si-pro: not recorded \(refused \(fake\)\)'
    }
}

Describe 'SQL-VA-BASELINE-1: the expected set (bounds the updater works out itself)' {
    It 'V1: the Pro database at a signed-grants-off install: the updater''s two roles, the signer in db_owner, the 4 signed procedures' {
        $e = New-Expected
        @($e.Members | ForEach-Object { '{0}|{1}' -f $_.Component, $_.Role } | Sort-Object) | Should -Be @('support-signer|db_owner', 'updater|db_ddladmin', 'updater|db_securityadmin')
        @($e.Signatures).Count | Should -Be 4
        $e.Ignored | Should -Be 0
    }
    It 'V4 (NEGATIVE): a forged record row for a SID that is not an install identity is never expected' {
        $rec = @(New-Record) + @(@{ RecordId = 99; Kind = 'role'; Component = 'updater'; PrincipalName = 'rogue'; PrincipalSid = '0x00AA'; PrincipalType = 'E'; RoleName = 'db_ddladmin' })
        $e = New-Expected -Record $rec
        @($e.Members | Where-Object { $_.Sid -eq '0x00AA' }).Count | Should -Be 0
        $e.Ignored | Should -Be 1
    }
    It 'V5 (NEGATIVE): a forged row "the engine in db_owner" / "the updater in db_owner" is filtered by the rights list' {
        $rec = @(New-Record) + @(@{ RecordId = 98; Kind = 'role'; Component = 'engine'; PrincipalName = 'id-si-engine'; PrincipalSid = $script:EngSid; PrincipalType = 'E'; RoleName = 'db_owner' }) +
               @(@{ RecordId = 97; Kind = 'role'; Component = 'updater'; PrincipalName = 'id-si-updater'; PrincipalSid = $script:UpdSid; PrincipalType = 'E'; RoleName = 'db_owner' })
        $e = New-Expected -Record $rec
        @($e.Members | Where-Object { $_.Role -eq 'db_owner' -and $_.Component -ne 'support-signer' }).Count | Should -Be 0
        $e.Ignored | Should -Be 2
    }
    It 'a "signer" that signs only some of the procedures, or another prefix, is not expected (none of its rows)' {
        $rec = @(New-Record | Where-Object { $_.ModuleName -ne 'cfg.supportgrantsweep' })
        $e = New-Expected -Record $rec
        @($e.Members | Where-Object Component -eq 'support-signer').Count | Should -Be 0
        @($e.Signatures).Count | Should -Be 0
        $rec2 = @(New-Record | ForEach-Object { $h = @{} + $_; if ($h.Component -eq 'support-signer') { $h.PrincipalName = 'my_signer_1' }; $h })
        @((New-Expected -Record $rec2).Signatures).Count | Should -Be 0
    }
    It 'the grant signer is expected only in the Pro database; the ledger''s scope gives the updater nothing' {
        $rec = @(@{ RecordId = 1; Kind = 'signature'; Component = 'grant-signer'; PrincipalName = 'si_grant_signer_1'; PrincipalSid = '0x0B'; PrincipalType = 'C'; ModuleName = 'cfg.applycomponentgrants'; CertThumbprint = '0x0C' })
        @((Get-SISqlVaExpectedSet -Record $rec -Scopes @('sqldb-si-pro') -IsPro $true).Signatures).Count | Should -Be 1
        @((Get-SISqlVaExpectedSet -Record $rec -Scopes @('sqldb-si-identity', 'support-dbs') -IsPro $false).Signatures).Count | Should -Be 0
        $u = @(New-Record | Where-Object Component -eq 'updater')
        @((Get-SISqlVaExpectedSet -Record $u -Identities @{ updater = $script:UpdSid } -RoleTokens $script:Tokens -Scopes (Get-SISqlVaScopes -Database 'sqldb-si-identity') -IsPro $false).Members).Count | Should -Be 0
    }
}

Describe 'SQL-VA-BASELINE-1: the decision per check' {
    It 'V2: an exact three-way match records the scan''s OWN rows (all three checks)' {
        foreach ($c in 'VA1258', 'VA2108', 'VA2129') {
            $s = New-Scan $c
            $d = Get-SISqlVaCheckDecision -Check $c -ScanResult $s -Live (New-Live) -Expected (New-Expected)
            $d.Action | Should -Be 'record' -Because "$c $($d.Reason)"
            ($d.Rows | ForEach-Object { $_ -join '|' }) | Should -Be ($s.queryResults | ForEach-Object { $_ -join '|' })
        }
    }
    It 'already the baseline = nothing written' {
        $s = New-Scan 'VA2108'
        (Get-SISqlVaCheckDecision -Check 'VA2108' -ScanResult $s -Baseline $s.queryResults -Live (New-Live) -Expected (New-Expected)).Action | Should -Be 'none'
    }
    It 'V3 (NEGATIVE): an extra db_owner in the scan and the live set: VA1258 and VA2108 are NOT recorded' {
        foreach ($c in 'VA1258', 'VA2108') {
            $d = Get-SISqlVaCheckDecision -Check $c -ScanResult (New-Scan $c -ExtraOwner) -Live (New-Live -ExtraOwner) -Expected (New-Expected)
            $d.Action | Should -Be 'none'
            $d.Reason | Should -Match 'not this install''s own grants'
            $d.Reason | Should -Not -Match 'someone-else' -Because 'no principal name in a line'
        }
    }
    It 'V6/V7: blocked (a support session open) records nothing; the Support app in the scan alone (not live) is "scan and live differ"' {
        (Get-SISqlVaCheckDecision -Check 'VA1258' -ScanResult (New-Scan 'VA1258') -Live (New-Live) -Expected (New-Expected) -Blocked 'a support session is open').Action | Should -Be 'none'
        $d = Get-SISqlVaCheckDecision -Check 'VA1258' -ScanResult (New-Scan 'VA1258' -ExtraOwner) -Live (New-Live) -Expected (New-Expected)
        $d.Action | Should -Be 'none'; $d.Reason | Should -Match 'not exactly one entry of the live set'
    }
    It 'V10: a scan row that is no live entry, or the live set holds one the scan does not show: not recorded' {
        (Get-SISqlVaCheckDecision -Check 'VA2108' -ScanResult (New-Scan 'VA2108') -Live (New-Live -NoSecAdmin) -Expected (New-Expected)).Action | Should -Be 'none'
        $d = Get-SISqlVaCheckDecision -Check 'VA2108' -ScanResult (New-Scan 'VA2108' -NoSecAdmin) -Live (New-Live) -Expected (New-Expected)
        $d.Action | Should -Be 'none'; $d.Reason | Should -Match 'the newest scan and the live set differ'
    }
    It 'V9: the updater''s db_securityadmin still there, but no longer in the record (taken away, or an earlier release''s): not recorded' {
        $d = Get-SISqlVaCheckDecision -Check 'VA2108' -ScanResult (New-Scan 'VA2108') -Live (New-Live) -Expected (New-Expected -Record (New-Record -NoSecAdmin))
        $d.Action | Should -Be 'none'
    }
    It 'V8: a baseline row no longer expected (its record row revoked) is NARROWED out even while blocked; none left = the baseline removed' {
        $base = (New-Scan 'VA2108').queryResults
        $exp = New-Expected -Record (New-Record -NoSecAdmin)
        $d = Get-SISqlVaCheckDecision -Check 'VA2108' -ScanResult $null -Baseline $base -Live (New-Live) -Expected $exp -Blocked 'a support session is open'
        $d.Action | Should -Be 'narrow'
        @($d.Rows | ForEach-Object { $_[1] }) | Should -Be @('db_ddladmin', 'db_owner')
        # the signer was dropped (a re-sign): its rows are no live entry any more
        $l = New-Live; $l.Members = @($l.Members | Where-Object Type -ne 'C')
        $d2 = Get-SISqlVaCheckDecision -Check 'VA1258' -Baseline (New-Scan 'VA1258').queryResults -Live $l -Expected (New-Expected) -Blocked 'x'
        $d2.Action | Should -Be 'delete'
    }
    It 'a baseline someone else set (not the one this step wrote) is left as it is -- never replaced, never narrowed' {
        $foreign = @(, @('customer-dba'))
        $d = Get-SISqlVaCheckDecision -Check 'VA1258' -ScanResult (New-Scan 'VA1258') -Baseline $foreign -Live (New-Live) -Expected (New-Expected) -Owned $false
        $d.Action | Should -Be 'none'; $d.Reason | Should -Match 'set by someone else'
    }
    It 'columns that are not the known ones: nothing written' {
        $s = New-Scan 'VA2108'; $s.ruleMetadata.queryCheck.columnNames = @('A', 'B')
        (Get-SISqlVaCheckDecision -Check 'VA2108' -ScanResult $s -Live (New-Live) -Expected (New-Expected)).Action | Should -Be 'none'
    }
    It 'the rows'' hash is order-free (what was written is recognised whatever order Azure returns it in)' {
        Get-SISqlVaRowsHash -Rows @(@('a', 'b'), @('c', 'd')) | Should -Be (Get-SISqlVaRowsHash -Rows @(@('c', 'd'), @('a', 'b')))
        Get-SISqlVaRowsHash -Rows @(@('a', 'b')) | Should -Not -Be (Get-SISqlVaRowsHash -Rows @(@('a', 'c')))
    }
}

Describe 'SQL-VA-BASELINE-1: the updater step (seams)' {
    BeforeAll {
        # the install's names by role come from the step's own defaults here: a suite run before this one in the same session
        # (the updater's -DefineOnly load) leaves Get-SIInstallName / Get-SIInstallNameCandidates behind with OTHER names, and the
        # updater's identity would then not be found (review 3.1.113: VA2108 left out in a shared run)
        if (Get-Command -Name Get-SIInstallName -ErrorAction SilentlyContinue) { Mock Get-SIInstallName { '' } }
        if (Get-Command -Name Get-SIInstallNameCandidates -ErrorAction SilentlyContinue) { Mock Get-SIInstallNameCandidates { @() } }
        function script:New-World([hashtable]$Opt = @{}) {
            $W = @{ Arm = New-Object System.Collections.Generic.List[string]; Order = New-Object System.Collections.Generic.List[string]; Bodies = @{}; State = $Opt.State; Writes = New-Object System.Collections.Generic.List[object]; Opt = $Opt }
            $live = New-Live -ExtraOwner:([bool]$Opt.ExtraOwner)
            $liveRows = New-Object System.Collections.Generic.List[object]
            $liveRows.Add(@{ Kind = 'read'; JitOpen = $(if ($Opt.ContainsKey('JitOpen')) { $Opt.JitOpen } else { 0 }); ReadUtc = $(if ($Opt.ReadUtc) { $Opt.ReadUtc } else { [datetime]::UtcNow.AddHours(-3) }) })
            foreach ($m in $live.Members) { $liveRows.Add(@{ Kind = 'member'; RoleName = $m.Role; PrincipalName = $m.Name; PrincipalSid = $m.Sid; PrincipalType = $m.Type }) }
            foreach ($s in $live.Signatures) { $liveRows.Add(@{ Kind = 'signature'; PrincipalName = $s.Name; PrincipalSid = $s.Sid; PrincipalType = 'C'; ModuleName = $s.Module; SignerName = $s.Signer; CertThumbprint = $s.Thumbprint; ModuleSha = $s.Sha; KeyRemoved = $true }) }
            $rec = New-Record
            $W.Store = [pscustomobject]@{ Server = 'sql-si-x'; Database = 'sqldb-si-pro'; Invoke = {
                param($q, $p, $mode)
                if ($q -match 'SELECT DISTINCT DatabaseName') { return , @(@{ DatabaseName = 'sqldb-si-pro' }) }
                if ($q -match 'FROM cfg\.SqlVaLiveSet WHERE DatabaseName') { return , $liveRows.ToArray() }
                if ($q -match 'FROM cfg\.SqlGrantRecord WHERE DatabaseName') { return , @($rec) }
                if ($q -match 'AS JitOpen') { return , @(@{ JitOpen = 0 }) }
                if ($q -match "Name = N'SqlVaBaseline'") { if ($mode -eq 'nonquery') { $W.Writes.Add($p); return }; if ($W.State) { return , @(@{ Value = $W.State }) }; return , @() }
                , @() }.GetNewClosure() }
            $ids = @(@{ name = 'id-si-updater'; id = '/x/id-si-updater'; properties = @{ clientId = $script:UpdCid } }, @{ name = 'id-si-engine'; id = '/x/id-si-engine'; properties = @{ clientId = $script:EngCid } })
            $jobs = @(@{ name = 'caj-si-updater'; identity = @{ userAssignedIdentities = @{ '/x/id-si-updater' = @{} } }; properties = @{ template = @{ containers = @(@{ env = @(@{ name = 'SI_UPDATER_CLIENT_ID'; value = $script:UpdCid }) }) } } },
                      @{ name = 'caj-si-collect'; identity = @{ userAssignedIdentities = @{ '/x/id-si-engine' = @{} } }; properties = @{ template = @{ containers = @(@{ env = @(@{ name = 'SI_UAMI_ClientId'; value = $script:EngCid }) }) } } })
            $W.Lists = { param($Kind) switch ($Kind) { 'identities' { $ids } 'jobs' { $jobs } default { @() } } }.GetNewClosure()
            # the scan results made HERE (a closure below does not see this file's functions)
            $scans = @{}; foreach ($c in 'VA1258', 'VA2108', 'VA2129') { $scans[$c] = New-Scan $c -ExtraOwner:([bool]$Opt.ExtraOwner) }
            $W.ArmSeam = {
                param($Method, $Path, $Body)
                $W.Arm.Add("$Method $Path"); $W.Order.Add("arm $Method")
                if ($W.Opt.ScansRefused -and $Path -match '/scans\?') { throw 'GET failed: HTTP 403: AuthorizationFailed' }
                if ($Path -match '/scans\?') { return [pscustomobject]@{ value = @([pscustomobject]@{ name = 'Scheduled-20261220'; properties = [pscustomobject]@{ scanId = 'Scheduled-20261220'; startTime = '2026-12-20T23:00:00Z' } }) } }
                if ($Path -match '/scanResults/(VA\d+)') { return [pscustomobject]@{ properties = $scans[$Matches[1]] } }
                if ($Method -eq 'GET' -and $Path -match '/baselines/default/rules/(VA\d+)') { $b = $W.Opt.Baseline; if ($b -and $b.ContainsKey($Matches[1])) { return [pscustomobject]@{ properties = [pscustomobject]@{ results = $b[$Matches[1]] } } }; throw 'GET failed: HTTP 400: No SQL vulnerability assessment baseline was found for rule' }
                if ($Method -in 'PUT', 'DELETE') { if ($W.Opt.PutRefused) { throw 'PUT failed: HTTP 403' }; $W.Bodies[$Path] = $Body; return $null }
                $null }.GetNewClosure()
            $W.Audit = { param($Action, $Outcome, $Text, $Target) if ($W.Opt.AuditFails) { throw 'the audit trail is not writable (fake)' }; $W.Order.Add("audit $Action $Outcome") }.GetNewClosure()
            $W
        }
        function script:Invoke-Step($W) { Invoke-SIUpdaterSqlVaBaselineStep -SIRoot $script:SIRoot -Store $W.Store -SubscriptionId 'sub-1' -ResourceGroup 'rg-si' -Version '3.1.114' -Arm $W.ArmSeam -Lists $W.Lists -Audit $W.Audit }
    }
    It 'records all three checks: per-rule PUT at api-version 2025-01-01 (never baselines/default alone), each AFTER its audit row; the hashes noted' {
        $W = New-World
        $r = Invoke-Step $W
        @($r.Written | Sort-Object) | Should -Be @('sqldb-si-pro|VA1258', 'sqldb-si-pro|VA2108', 'sqldb-si-pro|VA2129')
        $puts = @($W.Bodies.Keys)
        $puts.Count | Should -Be 3
        foreach ($p in $puts) { $p | Should -Match '^/subscriptions/sub-1/resourceGroups/rg-si/providers/Microsoft\.Sql/servers/sql-si-x/databases/sqldb-si-pro/sqlVulnerabilityAssessments/default/baselines/default/rules/VA\d{4}\?api-version=2025-01-01$' }
        $W.Bodies[@($puts | Where-Object { $_ -match 'VA2108' })[0]].properties.latestScan | Should -BeFalse
        $o = @($W.Order | Where-Object { $_ -match '^audit|^arm PUT' })
        for ($i = 0; $i -lt $o.Count; $i += 2) { $o[$i] | Should -Match '^audit sql\.va-baseline\.record ok'; $o[$i + 1] | Should -Be 'arm PUT' }
        $W.Writes.Count | Should -Be 1
        $st = ConvertFrom-SISqlVaState -Value ([string]$W.Writes[0].Value)
        $st.Count | Should -Be 3
        ($r.Lines -join "`n") | Should -Not -Match 'id-si-updater|si_support_signer' -Because 'no principal name in a log line'
    }
    It 'V3 (NEGATIVE, end to end): an extra db_owner: VA1258 and VA2108 stay findings; VA2129 is recorded' {
        $W = New-World @{ ExtraOwner = $true }
        $r = Invoke-Step $W
        @($r.Written) | Should -Be @('sqldb-si-pro|VA2129')
        ($r.Lines -join "`n") | Should -Not -Match 'someone-else'
    }
    It 'V6: a support session open in the live set: nothing recorded; V11: a live set older than 8 days: nothing recorded' {
        (Invoke-Step (New-World @{ JitOpen = 1 })).Written.Count | Should -Be 0
        $r = Invoke-Step (New-World @{ ReadUtc = [datetime]::UtcNow.AddDays(-9) })
        $r.Written.Count | Should -Be 0
        ($r.Lines -join "`n") | Should -Match 'days old \(more than 8\)'
    }
    It 'V12: the audit row cannot be written = no ARM write at all' {
        $W = New-World @{ AuditFails = $true }
        $r = Invoke-Step $W
        @($W.Arm | Where-Object { $_ -match '^(PUT|DELETE) ' }).Count | Should -Be 0
        ($r.Lines -join "`n") | Should -Match 'its audit row could not be written'
    }
    It 'V13: the scans refused (403) or a refused PUT: lines, never a throw, never a written state for a refused write' {
        $r = Invoke-Step (New-World @{ ScansRefused = $true })
        $r.Written.Count | Should -Be 0
        ($r.Lines -join "`n") | Should -Match 'scans were not read'
        $W = New-World @{ PutRefused = $true }
        $r2 = Invoke-Step $W
        $r2.Written.Count | Should -Be 0
        $W.Writes.Count | Should -Be 0
        ($W.Order -join ';') | Should -Match 'audit sql\.va-baseline\.record error'
    }
    It 'a baseline someone else set stays; the one this step wrote is recognised by its hash' {
        $mine = (New-Scan 'VA1258').queryResults
        $W = New-World @{ Baseline = @{ VA1258 = @(, @('customer-dba')); VA2108 = (New-Scan 'VA2108').queryResults; VA2129 = (New-Scan 'VA2129').queryResults } }
        $r = Invoke-Step $W
        @($W.Bodies.Keys | Where-Object { $_ -match 'VA1258|VA2108|VA2129' }).Count | Should -Be 0
        ($r.Lines -join "`n") | Should -Match 'VA1258: nothing written -- its baseline was set by someone else'
        ($r.Lines -join "`n") | Should -Match 'VA2108: nothing written -- its baseline was set by someone else'
        $st = '{"sqldb-si-pro|VA1258":"' + (Get-SISqlVaRowsHash -Rows $mine) + '"}'
        $W2 = New-World @{ Baseline = @{ VA1258 = $mine }; State = $st }
        $r2 = Invoke-Step $W2
        ($r2.Lines -join "`n") | Should -Match 'VA1258: nothing written -- already the baseline'
    }
    It 'S6 (review 3.1.113): live sets older than 8 days, without a readable time, or not recorded: the baselines the UPDATER owns are deleted (audit row first), anyone else''s stay' {
        $mine = (New-Scan 'VA1258').queryResults
        $st = '{"sqldb-si-pro|VA1258":"' + (Get-SISqlVaRowsHash -Rows $mine) + '"}'
        foreach ($case in @(@{ ReadUtc = [datetime]::UtcNow.AddDays(-9); Want = 'days old \(more than 8\)' }, @{ ReadUtc = 'not-a-time'; Want = 'no readable time' }, @{ NoLive = $true; Want = 'no live sets are recorded' })) {
            $W = New-World @{ ReadUtc = $case.ReadUtc; State = $st; Baseline = @{ VA1258 = $mine; VA2108 = @(, @('customer-dba')) } }
            if ($case.NoLive) { $inner = $W.Store.Invoke; $W.Store = [pscustomobject]@{ Server = 'sql-si-x'; Database = 'sqldb-si-pro'; Invoke = { param($q, $p, $m) if ($q -match 'FROM cfg\.SqlVaLiveSet WHERE DatabaseName') { return , @() }; & $inner $q $p $m }.GetNewClosure() } }
            $r = Invoke-Step $W
            @($r.Written) | Should -Be @('sqldb-si-pro|VA1258') -Because $case.Want
            @($W.Arm | Where-Object { $_ -match '^DELETE ' }).Count | Should -Be 1
            @($W.Arm | Where-Object { $_ -match '^DELETE .*/rules/VA1258\?api-version=2025-01-01$' }).Count | Should -Be 1
            @($W.Arm | Where-Object { $_ -match '^PUT ' }).Count | Should -Be 0 -Because 'nothing is recorded on stale live sets'
            $o = @($W.Order | Where-Object { $_ -match '^audit|^arm DELETE' })
            $o[0] | Should -Match '^audit sql\.va-baseline\.narrow ok'; $o[1] | Should -Be 'arm DELETE'
            ($r.Lines -join "`n") | Should -Match $case.Want
            (ConvertFrom-SISqlVaState -Value ([string]$W.Writes[0].Value)).ContainsKey('sqldb-si-pro|VA1258') | Should -BeFalse
        }
        # the audit row cannot be written: nothing deleted
        $W2 = New-World @{ ReadUtc = [datetime]::UtcNow.AddDays(-9); State = $st; Baseline = @{ VA1258 = $mine }; AuditFails = $true }
        $null = Invoke-Step $W2
        @($W2.Arm | Where-Object { $_ -match '^DELETE ' }).Count | Should -Be 0
        # fresh live sets: the updater's own baseline is kept (already the baseline)
        $W3 = New-World @{ State = $st; Baseline = @{ VA1258 = $mine } }
        $null = Invoke-Step $W3
        @($W3.Arm | Where-Object { $_ -match '^DELETE .*VA1258' }).Count | Should -Be 0
    }
    It 'nothing recorded by the database job yet (a Community install before its first update with this release): one line, no ARM call' {
        $W = New-World
        $W.Store = [pscustomobject]@{ Server = 's'; Database = 'sqldb-si-pro'; Invoke = { param($q, $p, $m) , @() } }
        $r = Invoke-Step $W
        $W.Arm.Count | Should -Be 0
        ($r.Lines -join "`n") | Should -Match 'nothing recorded yet'
    }
}

Describe 'SQL-VA-BASELINE-1: the wiring (a green unit test never proves reachability)' {
    It 'the database job loads the file and runs the record step after its read-back, never as part of its verdict' {
        $src = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'setup', '_shared', 'SI-DbInitJob.ps1'))
        $src | Should -Match "'setup/_shared/SI-SqlVaBaseline\.ps1'"
        $i = $src.IndexOf('Invoke-SISqlVaRecordStep -Sql $Sql'); $i | Should -BeGreaterThan 0
        $src.IndexOf('$t = Test-SIDbInitReadBack') | Should -BeLessThan $i
        $src.IndexOf("if (-not `$t.Ok) {", $i) | Should -BeGreaterThan $i
    }
    It 'the updater loads its step and runs it on every run in the post-roll block' {
        $src = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'container', 'updater', 'Start-SIUpdater.ps1'))
        $src | Should -Match "_shared/SI-UpdaterSqlVaBaseline\.ps1"
        $src | Should -Match 'Invoke-SIUpdaterSqlVaBaselineStep -SIRoot \$siAutoRoot -Store \$proStore'
        $src.IndexOf('Invoke-SIUpdaterSqlVaBaselineStep -SIRoot') | Should -BeGreaterThan $src.IndexOf('Invoke-SIUpdaterSupportStandingRecheck -SIRoot')
    }
    It 'the updater image carries the library and the rights list (setup/ is copied whole) and its own step (_shared/ is copied whole)' {
        $df = [IO.File]::ReadAllText([IO.Path]::Combine($script:SIRoot, 'container', 'updater', 'Dockerfile'))
        $df | Should -Match 'COPY setup/ /si/setup/'
        $df | Should -Match 'COPY container/updater/_shared/ \./_shared/'
        $df | Should -Match 'COPY VERSION /si/'
    }
}
