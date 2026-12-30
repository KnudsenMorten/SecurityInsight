#Requires -Version 5.1
<#
    #1021 -- THE SUPPORT GRANT'S SQL, static (engine\pro-settings\SI-SupportGrantSql.ps1):
      * sql\si-pro-settings.sql carries the generated block WORD FOR WORD (one source), additive, one guarded statement per
        batch, the procedures created ONCE (never CREATE OR ALTER: that would drop the signature on every update);
      * the procedures: signed check first; the principal from cfg.SupportConsent, never a parameter; the LOWER level; at
        most 8 h (a support session, owner 2026-11-04); only db_owner / db_datareader ever added or removed; the close never DROPs a user, never touches the
        read-only role, removes only PreExisting = 0 markers; every value a parameter;
      * the admin steps ONLY ADD (no DROP USER / DROP MEMBER / REVOKE); the sign step compares the release's SHA-256 before
        signing, 2099, private key removed, signer in db_owner; DENY ALTER to the updater; derived never replaces customer;
      * the engine's grants: EXECUTE on the four procedures and nothing on the tables (DENY); the web app: the sweep only;
        the inventory sees only the four EXECUTEs from engine code.
#>

BeforeAll {
    $script:SIRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:SIRoot 'engine\pro-settings\SI-SupportGrantSql.ps1')
    . (Join-Path $script:SIRoot 'engine\_shared\SI-SchemaGate.ps1')
    $script:File = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'sql\si-pro-settings.sql')) -replace "`r`n", "`n"
    $script:Schema = Get-SISupportGrantSchemaSql
    $script:Proc = @{}; foreach ($n in 'Open', 'Close', 'Sweep', 'Status') { $script:Proc[$n] = Get-SISupportGrantProcedureText -Name $n }
    $script:App = '11111111-2222-3333-4444-555555555555'
    $script:Steps = @(Get-SISupportGrantAdminSteps -ClientId $script:App -UserName 'Invardia Support' -Level setup -Source customer)
}

Describe 'ONE source: the schema file carries the generated block word for word' -Tag 'none' {
    It 'sql\si-pro-settings.sql has exactly the block (markers and all)' {
        $script:File.Contains((Get-SISupportGrantSchemaFileBlock)) | Should -BeTrue -Because 'regenerate the block from Get-SISupportGrantSchemaFileBlock'
        ([regex]::Matches($script:File, 'GENERATED SUPPORT GRANT')).Count | Should -Be 2
    }
    It 'additive (the schema gate), one guarded statement per batch, every CREATE guarded' {
        (Test-SISchemaIsAdditive -Sql $script:Schema).IsAdditive | Should -BeTrue
        $batches = @(($script:Schema -split '(?m)^\s*$') | Where-Object { ($_ -replace '(?m)^\s*--.*$', '').Trim() })
        foreach ($b in $batches) { @([regex]::Matches(($b -replace '(?m)^\s*--.*$', ''), '(?im)^IF\b')).Count | Should -BeLessOrEqual 1 }
        foreach ($t in (Get-SISupportGrantContract).Tables) { $script:Schema | Should -Match ("IF OBJECT_ID\(N'{0}'\) IS NULL\nCREATE TABLE {0}" -f [regex]::Escape($t)) }
    }
    It 'the procedures are created ONCE and never altered by a release (an ALTER would drop the signature)' {
        foreach ($p in (Get-SISupportGrantContract).Procedures) { $script:Schema | Should -Match ("IF OBJECT_ID\(N'{0}'\) IS NULL EXEC \(N'CREATE PROCEDURE {0}" -f [regex]::Escape($p)) }
        $script:Schema | Should -Not -Match '(?i)CREATE OR ALTER PROCEDURE'
        $script:Schema | Should -Not -Match '(?i)ALTER PROCEDURE'
    }
    It 'the SHA-256 the sign step compares is the stored text''s (UTF-16LE, line endings removed)' {
        $h = Get-SISupportGrantProcedureSha256 -Name Open
        $h | Should -Match '^0x[0-9A-F]{64}$'
        $sha = [Security.Cryptography.SHA256]::Create()
        try { '0x' + (($sha.ComputeHash([Text.Encoding]::Unicode.GetBytes(($script:Proc['Open'] -replace "`r", ''))) | ForEach-Object { $_.ToString('X2') }) -join '') | Should -Be $h } finally { $sha.Dispose() }
    }
}

Describe 'the procedures: the principal, the level, the time, what is removed' {
    It 'each changing procedure checks its OWN signature first (51801)' {
        foreach ($n in 'Open', 'Close', 'Sweep') {
            $t = $script:Proc[$n]
            $t | Should -Match 'cp\.major_id = @@PROCID AND c\.name LIKE N''si_support_signer%'''
            $t.IndexOf('THROW 51801') | Should -BeLessThan $t.IndexOf('BEGIN TRANSACTION')
        }
    }
    It 'OPEN: the principal is ALWAYS the consent''s app (no principal parameter); the lower level; at most 8 h; a reason; a GUID request id' {
        $t = $script:Proc['Open']
        $t | Should -Match 'SELECT @app = AppId, @consent = \[Level\] FROM cfg\.SupportConsent WITH \(UPDLOCK, HOLDLOCK\) WHERE Id = 1'
        $t | Should -Match 'SET @sid = CONVERT\(varbinary\(16\), @app\)'
        ($t -split "`n" | Select-Object -First 3) -join ' ' | Should -Not -Match '(?i)@(Sid|AppId|User|Principal|Role)\b'
        $t | Should -Match "WHEN @Level = N'setup' AND @consent = N'setup' THEN N'setup' ELSE N'troubleshoot'"
        $t | Should -Match "CASE @granted WHEN N'setup' THEN N'db_owner' ELSE N'db_datareader' END"
        $t | Should -Match 'DATEADD\(MINUTE, 482, @now\)' -Because 'a support session is at most 8 hours (+2 minutes for the clocks)'
        $t | Should -Match 'in the next 8 hours'
        $t | Should -Not -Match '1442|24 hours'
        $t | Should -Match 'THROW 51803'
        $t | Should -Match 'LEN\(@Reason\) > 200'
    }
    It 'OPEN: the role change and its marker in ONE transaction; a new open extends; the read-back is from the catalog' {
        $t = $script:Proc['Open']
        $b = $t.IndexOf('BEGIN TRANSACTION'); $c = $t.IndexOf('COMMIT TRANSACTION')
        $t.IndexOf('ALTER ROLE ') | Should -BeGreaterThan $b; $t.IndexOf('INSERT cfg.SupportJitMarker') | Should -BeLessThan $c
        $t | Should -Match 'SET XACT_ABORT ON'
        $t | Should -Match 'UPDATE cfg\.SupportJitMarker SET ExpiresUtc = @until WHERE ClosedUtc IS NULL AND ExpiresUtc < @until'
        $t.Substring($c) | Should -Match 'sys\.database_role_members'
    }
    It 'CLOSE / SWEEP: never a DROP USER, never the read-only role, only the two JIT roles, only what a marker ADDED (PreExisting = 0); the sweep only the expired' {
        foreach ($n in 'Close', 'Sweep') {
            $t = $script:Proc[$n]
            $t | Should -Not -Match '(?i)DROP USER'
            $t | Should -Not -Match "(?i)ALTER ROLE \[?si_support_read"
            $t | Should -Match "t\.PreExisting = 0 AND t\.RoleName IN \(N'db_owner', N'db_datareader'\)"
            $t | Should -Match 'DROP MEMBER'
            $t | Should -Match 'ReadOnlyHeld'
        }
        $script:Proc['Sweep'] | Should -Match 'ClosedUtc IS NULL AND ExpiresUtc <= @now'
        $script:Proc['Close'] | Should -Not -Match 'ExpiresUtc <= @now'
    }
    It 'the marker table accepts only the two JIT roles; the consent table one row of troubleshoot | setup, customer | derived' {
        $script:Schema | Should -Match "CK_SupportJitMarker_Role CHECK \(RoleName IN \(N'db_owner', N'db_datareader'\)\)"
        $script:Schema | Should -Match 'CK_SupportConsent_One CHECK \(Id = 1\)'
        $script:Schema | Should -Match "CK_SupportConsent_Source CHECK \(Source IN \(N'customer', N'derived'\)\)"
    }
    It 'the consent trigger: the database owner, or the updater ONCE with a DERIVED consent into the empty table -- nobody else' {
        $script:Schema | Should -Match "IF ISNULL\(IS_ROLEMEMBER\(N''db_owner''\), 0\) = 1 RETURN;"
        $script:Schema | Should -Match "NOT EXISTS \(SELECT 1 FROM inserted WHERE Source <> N''derived''\)"
        # the level set in the Invardia portal: the updater may write a row ONLY as ConsentedBy 'Invardia portal' (or remove it)
        $script:Schema | Should -Match "AND NOT EXISTS \(SELECT 1 FROM inserted WHERE Source <> N''customer'' OR ConsentedBy <> N''Invardia portal''\) RETURN;"
        $script:Schema | Should -Match 'THROW 51806'
        # nothing else gains a right: the engine's roles are named nowhere in the trigger
        $tr = [regex]::Match($script:Schema, '(?s)CREATE OR ALTER TRIGGER cfg\.TR_SupportConsent_Owner.*?END''\);').Value
        $tr | Should -Not -Match 'si_engine|si_heartbeat|db_datawriter'
    }
    It 'every call the job and the heartbeat send passes the values as PARAMETERS' {
        Get-SISupportGrantCallSql -Name Open | Should -Be 'EXEC cfg.SupportGrantOpen @RequestId = @RequestId, @Level = @Level, @MaxUntilUtc = @MaxUntilUtc, @Reason = @Reason, @Ticket = @Ticket, @StartedBy = @StartedBy;'
        Get-SISupportGrantCallSql -Name Close | Should -Match '^EXEC cfg\.SupportGrantClose @RequestId = @RequestId, @Reason = @Reason, @StartedBy = @StartedBy;$'
    }
}

Describe 'the admin steps ONLY ADD (4a) and sign only this release''s text' {
    It 'an earlier release''s open procedure (24 h) reaches this release''s text through the admin steps ONLY: dropped by its exact SHA-256, created again, signed' {
        # tests\fixtures\support-grant-open-24h.sql.txt: the open procedure exactly as the releases before the 8 h rule created it
        $old = ([IO.File]::ReadAllText((Join-Path $script:SIRoot 'tests\fixtures\support-grant-open-24h.sql.txt')) -replace "`r", '').TrimEnd()
        $old | Should -Match 'DATEADD\(MINUTE, 1442, @now\)'
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $oldHash = '0x' + (($sha.ComputeHash([Text.Encoding]::Unicode.GetBytes($old)) | ForEach-Object { $_.ToString('X2') }) -join '') } finally { $sha.Dispose() }
        @((Get-SISupportGrantContract).Earlier['Open']) | Should -Contain $oldHash -Because 'the earlier text is known by its exact hash'
        $oldHash | Should -Not -Be (Get-SISupportGrantProcedureSha256 -Name Open)
        # the drop: in the admin schema step, BEFORE the create, only for the listed hash -- never in the file the updater runs
        $renew = Get-SISupportGrantRenewSql
        # (#1547: the IN list holds every earlier text -- the 24 h one among them)
        $renew | Should -Match ([regex]::Escape("IF OBJECT_ID(N'cfg.SupportGrantOpen') IS NOT NULL AND HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(OBJECT_ID(N'cfg.SupportGrantOpen')), NCHAR(13), N'')) IN (") + '[^)]*' + [regex]::Escape($oldHash) + '[^)]*\) DROP PROCEDURE cfg\.SupportGrantOpen;')
        @([regex]::Matches($renew, 'DROP PROCEDURE')).Count | Should -Be 2 -Because 'the open and (#1547) the status procedure have earlier texts; close and sweep none'
        $schemaStep = @($script:Steps | Where-Object Step -eq 'schema')[0].Sql
        $schemaStep.IndexOf('DROP PROCEDURE cfg.SupportGrantOpen') | Should -BeLessThan $schemaStep.IndexOf("IF OBJECT_ID(N'cfg.SupportGrantOpen') IS NULL EXEC (N'CREATE PROCEDURE")
        $script:Schema | Should -Not -Match 'DROP PROCEDURE' -Because 'the schema file (run by the updater) never drops a procedure'
        $script:File | Should -Not -Match 'DROP PROCEDURE cfg\.SupportGrant'
        # the sign step still signs only this release's text
        @($script:Steps | Where-Object Step -eq 'sign')[0].Sql | Should -Not -Match ([regex]::Escape($oldHash))
    }
    It 'in order: schema, user, consent, sign, grants -- and nothing removes a role, a user or a right' {
        $script:Steps.Step -join ';' | Should -Be 'schema;user;consent;sign;grants'
        foreach ($s in $script:Steps | Where-Object Step -ne 'schema') {
            # #1374: the sign step's ONE drop is a predecessor support signer's certificate user (held by the test below) --
            # never the Support app, a product identity, a role or a right
            $sql = $s.Sql
            if ($s.Step -eq 'sign') { $sql = $sql.Replace("SET @ds = N'DROP USER ' + QUOTENAME(@oldu) + N';'", '') }
            $sql | Should -Not -Match '(?i)DROP USER|DROP MEMBER|REVOKE |DELETE FROM'
        }
    }
    It 'user: the Support app''s own user by SID (its client id) when it has none, and the READ-ONLY role (metadata and health, no data)' {
        $u = @($script:Steps | Where-Object Step -eq 'user')[0].Sql
        $u | Should -Match ('WITH SID = {0}, TYPE = E' -f (ConvertTo-SISupportGrantSid -ClientId $script:App))
        $u | Should -Match 'GRANT VIEW DEFINITION TO \[si_support_read\];'
        $u | Should -Match 'GRANT VIEW DATABASE STATE TO \[si_support_read\];'
        $u | Should -Match 'GRANT SHOWPLAN TO \[si_support_read\];' -Because 'owner 2026-11-27: query plans, never data'
        $u | Should -Not -Match '(?i)db_owner|db_datareader|GRANT SELECT'
    }
    It 'consent: a derived consent never replaces the customer''s; no -Level = no consent step' {
        $d = @(Get-SISupportGrantAdminSteps -ClientId $script:App -Level troubleshoot -Source derived | Where-Object Step -eq 'consent')[0].Sql
        $d | Should -Match "AND NOT EXISTS \(SELECT 1 FROM cfg\.SupportConsent WHERE Id = 1 AND Source = N'customer'\)"
        @(Get-SISupportGrantAdminSteps -ClientId $script:App | Where-Object Step -eq 'consent').Count | Should -Be 0
    }
    It 'sign: the release''s SHA-256 of all four, refused otherwise (nothing signed); 2099; the signer in db_owner; the private key REMOVED last' {
        $s = @($script:Steps | Where-Object Step -eq 'sign')[0].Sql
        foreach ($n in 'Open', 'Close', 'Sweep', 'Status') { $s | Should -Match ([regex]::Escape((Get-SISupportGrantProcedureSha256 -Name $n))) }
        $s | Should -Match "HASHBYTES\('SHA2_256', REPLACE\(OBJECT_DEFINITION"
        $s.IndexOf('THROW 51807') | Should -BeLessThan $s.IndexOf('CREATE CERTIFICATE')
        $s | Should -Match "EXPIRY_DATE = ''20991231''"
        $s | Should -Match 'ALTER ROLE db_owner ADD MEMBER '' \+ QUOTENAME\(@cert\)'
        $s.IndexOf('ADD SIGNATURE') | Should -BeLessThan $s.IndexOf('REMOVE PRIVATE KEY')
    }
    It '#1374 sign: a predecessor support signer that signs NOTHING is dropped in the same batch -- its certificate user first, then the certificate; one that still signs is never touched' {
        $s = @($script:Steps | Where-Object Step -eq 'sign')[0].Sql
        $px = (Get-SISupportGrantContract).SignerPrefix
        $s | Should -Match ([regex]::Escape("SELECT c.name FROM sys.certificates AS c WHERE c.name LIKE N'$px%' AND NOT EXISTS (SELECT 1 FROM sys.crypt_properties AS cp WHERE cp.thumbprint = c.thumbprint)"))
        $s | Should -Match ([regex]::Escape("WHERE c.name = @oldc AND u.[type] = 'C'")) -Because 'only the certificate''s own user'
        $s.IndexOf("N'DROP USER ' + QUOTENAME(@oldu)") | Should -BeLessThan $s.IndexOf("N'DROP CERTIFICATE ' + QUOTENAME(@oldc)")
        $s.IndexOf('REMOVE PRIVATE KEY') | Should -BeLessThan $s.IndexOf('DECLARE oldsig CURSOR') -Because 'after the re-sign, in the same batch'
        $s.IndexOf('DECLARE oldsig CURSOR') | Should -BeLessThan $s.LastIndexOf('SELECT CONVERT(nvarchar(10), COUNT(*)) AS Value') -Because 'the read-back counts after the clean-up'
        @([regex]::Matches($s, '(?i)DROP\s+(USER|CERTIFICATE)')).Count | Should -Be 2
        $s | Should -Not -Match '(?i)DROP\s+(ROLE|LOGIN|PROCEDURE|TABLE)'
    }
    It 'grants: EXECUTE for the engine (4) and the web app (sweep); DENY writes on the tables to the product roles; DENY ALTER to the updater' {
        $g = @($script:Steps | Where-Object Step -eq 'grants')[0].Sql
        foreach ($p in (Get-SISupportGrantContract).Procedures) { $g | Should -Match ("GRANT EXECUTE ON OBJECT::{0} TO \[si_engine\]" -f [regex]::Escape($p)) }
        $g | Should -Match 'GRANT EXECUTE ON OBJECT::cfg\.SupportGrantSweep TO \[si_web\]'
        $g | Should -Not -Match 'cfg\.SupportGrantOpen TO \[si_web\]'
        foreach ($t in (Get-SISupportGrantContract).Tables) { $g | Should -Match ("DENY INSERT, UPDATE, DELETE ON OBJECT::{0} TO \[si_engine\]" -f [regex]::Escape($t)) }
        $g | Should -Match 'DENY ALTER ON OBJECT::cfg\.SupportGrantOpen TO \[si_updater\]'
    }
    It 'the read-back names every gap in plain words; a complete row is Ok' {
        $ok = ConvertFrom-SISupportGrantState -Row @{ Database = 'd'; Tables = 3; Procedures = 4; Current = 4; Signed = 4; SignerOwner = 1; UserPresent = 1; ReadOnlyHeld = 1; Consent = 'setup|customer'; EngineExecute = 4 }
        $ok.Ok | Should -BeTrue
        $bad = ConvertFrom-SISupportGrantState -Row @{ Database = 'd'; Tables = 3; Procedures = 4; Current = 4; Signed = 2; SignerOwner = 0; UserPresent = 1; ReadOnlyHeld = 0; Consent = ''; EngineExecute = 0 }
        $bad.Ok | Should -BeFalse
        ($bad.Lines -join ' | ') | Should -Match 'signed.*db_owner.*read-only role.*no consent.*EXECUTE'
    }
    It 'SHOWPLAN on the read-only role (owner 2026-11-27): read back; a role WITHOUT it is a note only, never a failed check' {
        (Get-SISupportGrantStateSql -ClientId $script:App) | Should -Match "permission_name = N'SHOWPLAN'"
        $row = @{ Database = 'd'; Tables = 3; Procedures = 4; Current = 4; Signed = 4; SignerOwner = 1; UserPresent = 1; ReadOnlyHeld = 1; Consent = 'setup|customer'; EngineExecute = 4 }
        $without = ConvertFrom-SISupportGrantState -Row ($row + @{ ReadRolePlan = 0 })
        $without.Ok | Should -BeTrue -Because 'an install made before 2026-11-27 must not fail any check'
        $without.Lines | Should -BeNullOrEmpty
        $without.ReadRolePlan | Should -BeFalse
        $without.Notes | Should -Be @('the read-only support role cannot read query plans yet')
        $with = ConvertFrom-SISupportGrantState -Row ($row + @{ ReadRolePlan = 1 })
        $with.ReadRolePlan | Should -BeTrue; $with.Notes | Should -BeNullOrEmpty
        $unknown = ConvertFrom-SISupportGrantState -Row $row
        $unknown.ReadRolePlan | Should -BeNullOrEmpty; $unknown.Notes | Should -BeNullOrEmpty -Because 'not read = no note'
    }
}

Describe 'the engine''s and the web app''s rights on the support grant (least privilege)' {
    It 'the engine: EXECUTE on the four procedures; SELECT on the marks and the grants, nothing on the agreement; DENY writes on the three tables; the inventory sees only those' {
        . (Join-Path $script:SIRoot 'engine\pro-settings\SI-EngineGrants.ps1')
        $rows = Get-SIEngineGrantList
        foreach ($p in (Get-SISupportGrantContract).Procedures) { @($rows | Where-Object { $_.Kind -eq 'object' -and $_.Target -eq $p -and $_.Permission -eq 'EXECUTE' }).Count | Should -Be 1 }
        foreach ($t in (Get-SISupportGrantContract).Tables) {
            # Invardia 2026-12-29: a repair and an added person are judged by the marks and grants, so the engine reads those two (never the agreement)
            @($rows | Where-Object { $_.Kind -eq 'object' -and $_.Target -eq $t } | ForEach-Object { $_.Permission }) | Should -Be @(if ($t -in 'cfg.SupportGrant', 'cfg.SupportJitMarker') { 'SELECT' })
            @($rows | Where-Object { $_.Kind -eq 'deny' -and $_.Target -eq $t }).Count | Should -Be 3
        }
        $all = Get-SIEngineSqlReference -SIRoot $script:SIRoot   # answers ONE array (unrolled below)
        $refs = @($all | ForEach-Object { $_ } | Where-Object { $_.Object -like 'cfg.Support*' })
        # #1637: the ONE other read of a cfg.Support* table -- the heartbeat's SELECT of the updater's check of the support
        # query job (cfg.SupportQueryInstall.DriftJson, Get-SIHeartbeatFieldsCfgSql in engine\_shared\SI-HeartbeatFields.ps1,
        # for si-upd-0808). A read only: the engine is DENIED every write to that table (SI-EngineGrants.ps1).
        # owner 2026-12-16 (support add-person): the grant job's check of a signed change request reads the install's own ids
        # and recorded support level from the same row (engine\_shared\SI-SupportAccessAdd.ps1, Get-SISupportAccessAddHandoverSql
        # 'Install') -- a read only, as above.
        $allowedReads = @(@($refs | Where-Object { $_.Object -eq 'cfg.SupportQueryInstall' -and $_.Permission -eq 'SELECT' }))
        # SUPPORT-CHANGE-SIGNED-1: the signed support-session open's gate reads the install's own Invardia ids there too (read only)
        @($allowedReads | ForEach-Object { ([string]$_.File).Replace('\', '/') } | Sort-Object -Unique) | Should -Be @('engine/_shared/SI-HeartbeatFields.ps1', 'engine/_shared/SI-SupportAccessAdd.ps1', 'engine/support-grant/SI-SupportChangeVerify.ps1')
        $refs = @($refs | Where-Object { -not ($_.Object -eq 'cfg.SupportQueryInstall' -and $_.Permission -eq 'SELECT') })
        $sessions = @($refs | Where-Object { $_.Object -in 'cfg.SupportGrant', 'cfg.SupportJitMarker' -and $_.Permission -eq 'SELECT' })
        @($sessions | ForEach-Object { ([string]$_.File).Replace('\', '/') } | Sort-Object -Unique) | Should -Be @('engine/_shared/SI-SupportAccessAdd.ps1', 'engine/support-grant/SI-SupportGrant.ps1')
        $refs = @($refs | Where-Object { $_ -notin $sessions })
        # owner decision a916bd92 (2026-12-16, "A) Yes: give the engine EXECUTE on that one procedure"): the ONE new right --
        # EXECUTE on cfg.SupportChangeClaim, called ONLY from the signed open's batch in the gate file (the nonce claimed once in
        # the add-person journal cfg.SupportChangeJournal, in the open's own transaction). No other cfg.Support* procedure.
        $claim = @($refs | Where-Object { $_.Object -eq 'cfg.SupportChangeClaim' })
        @($claim | ForEach-Object { '{0}|{1}' -f ([string]$_.File).Replace('\', '/'), $_.Permission } | Sort-Object -Unique) | Should -Be @('engine/support-grant/SI-SupportChangeVerify.ps1|EXECUTE', 'engine/support-grant/SI-SupportChangeVerify.ps1|VIEW') -Because 'VIEW is the name in HAS_PERMS_BY_NAME: whether the claim''s right is in place; EXECUTE gives it'
        @($refs | Where-Object { $_.Object -eq 'cfg.SupportChangeJournal' }) | Should -BeNullOrEmpty -Because 'the engine never touches the journal table itself -- only through the one procedure'
        @($refs | Where-Object { $_.Permission -notin 'EXECUTE', 'VIEW' }) | Should -BeNullOrEmpty
        @($refs | Where-Object Permission -eq 'EXECUTE' | ForEach-Object Object | Sort-Object -Unique) | Should -Be @('cfg.SupportChangeClaim', 'cfg.SupportGrantClose', 'cfg.SupportGrantOpen', 'cfg.SupportGrantStatus', 'cfg.SupportGrantSweep')
    }
    It 'the web app: EXECUTE on the sweep only; its sweep sends nothing but the procedure' {
        $g = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'pro-management\deploy\SI-ManagementGrants.ps1'))
        $g | Should -Match "@\{ Object = 'cfg\.SupportGrantSweep';\s+Verbs = 'EXECUTE' \}"
        $g | Should -Not -Match "cfg\.Support(Consent|JitMarker|GrantOpen|GrantClose)'"
        $cs = [IO.File]::ReadAllText((Join-Path $script:SIRoot 'pro-management\src\SI.Management.Web\Support\SupportGrantSweep.cs'))
        $cs | Should -Match "EXEC cfg\.SupportGrantSweep @By = N'web app';"
        $cs | Should -Match 'TimeSpan\.FromMinutes\(30\)' -Because 'every 30 minutes since the idle web app no longer keeps its database awake (the heartbeat tick sweeps every 15)'
        [IO.File]::ReadAllText((Join-Path $script:SIRoot 'pro-management\src\SI.Management.Web\Notify\WebFeatureServices.cs')) | Should -Match 'AddHostedService<SI\.Management\.Web\.Support\.SupportGrantSweep>'
    }
}
