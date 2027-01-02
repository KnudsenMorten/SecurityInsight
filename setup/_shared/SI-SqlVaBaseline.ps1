#Requires -Version 5.1
<#
    SecurityInsight -- DEFENDER'S SQL VULNERABILITY-ASSESSMENT ROWS ANSWERED BY A PER-INSTALL BASELINE (framework
    SQL-VA-BASELINE-1 v3, Invardia 2026-12-22; SI #1764). PURE: SQL text and decisions only, no I/O. PS 5.1 safe; no module.

    THE THREE CHECKS (the rule queries as Defender ran them at the internal install, read 2026-12-23):
      VA1258  db_owner members other than dbo                         columns: Owner
      VA2108  members of bulkadmin / db_accessadmin / db_securityadmin / db_ddladmin / db_backupoperator, and of db_owner
              other than dbo                                          columns: Principal | Role | Principal Type | Authentication Type
      VA2129  signed modules (procedures, functions, triggers)        columns: Module | Signing Object | Signing Object Owner |
                                                                      Signing Object Thumbprint | Last Definition Modify Date | Signing Object Type
    TWO JOBS, ONE RULE EACH SIDE
      * THE DATABASE JOB (caj-si-dbinit, the SQL admin group = dbo; it sees every member) is the ONLY job that adds a fixed-role
        member or a signature, so it is the one that RECORDS what it granted (cfg.SqlGrantRecord, from its READ-BACK, never from
        intent) and the LIVE SETS of each product database (cfg.SqlVaLiveSet). A record row whose membership / signature the
        catalog no longer shows is marked revoked (any path removed it). No copy from the catalog: what this run did not grant
        is never recorded -- with ONE exception, proven and not copied (3.1.121): the support signer of an install made before
        the record existed (Get-SISqlVaProvenSupportSigner). Without it no existing install ever got a baseline. Signing
        again instead would change the support access of every running install, which an update never does.
        The grant procedure's signer needs no exception: its sign step is planned in every update where the procedure is.
      * THE UPDATER (Contributor on the install resource group) computes the EXPECTED set = the active record rows that fall
        inside bounds it works out ITSELF (the install's identities by client id over ARM, the db_* roles the release's rights
        list gives each, the product's signers by prefix on the product's own procedures) -- a forged record row can never
        widen it. It records a check's baseline ONLY when the newest Defender scan rows = the live set = the expected set
        (both ways); it NARROWS a baseline that holds a row no longer expected (never widens). Nothing is recorded while a
        Support session is open (the Support app is never expected).
#>

function Get-SISqlVaNames {
    <# PURE. The fixed names and literals (a function, not a $script: value: a caller that dot-sources this file inside a
       function sees it). SupportProcedures / SupportSignerPrefix / GrantProcedures / GrantSignerPrefix are COPIES of
       engine\pro-settings\SI-SupportGrantSql.ps1 and SI-GrantProcedure.ps1 (the updater image does not carry those files);
       a test proves the copies equal. #>
    [ordered]@{
        Checks              = @('VA1258', 'VA2108', 'VA2129')
        ArmApi              = '2025-01-01'
        MaxAgeDays          = 8
        RecordTable         = 'cfg.SqlGrantRecord'
        LiveTable           = 'cfg.SqlVaLiveSet'
        # the fixed roles VA2108 reports besides db_owner (its own query); db_owner is reported for every member but dbo
        HighImpactRoles     = @('bulkadmin', 'db_accessadmin', 'db_securityadmin', 'db_ddladmin', 'db_backupoperator')
        SupportSignerPrefix = 'si_support_signer'
        SupportProcedures   = @('cfg.SupportGrantOpen', 'cfg.SupportGrantClose', 'cfg.SupportGrantSweep', 'cfg.SupportGrantStatus')
        GrantSignerPrefix   = 'si_component_signer'
        GrantProcedures     = @('sigrant.ApplyComponentGrants')
        Components          = @('engine', 'web', 'mcp', 'tagging', 'updater')
        # THE BOUND of the record roles, per component and rights-list scope: what the release's rights list gives (its
        # sql-role rights' db_* words) -- the updater image and the Community edition do not carry the rights list itself, so
        # this is its copy, and two tests hold it: SIv3-IdentityRightsList (= the rights list) and SIv3-SqlVaBaseline (= the
        # updater's grant SQL in both modes). No other component holds a VA2108 role anywhere.
        ComponentRoles      = @{ updater = @{ 'sqldb-si-pro' = @('db_ddladmin', 'db_securityadmin') } }
        # each check's key columns (the rule metadata's columnNames as read 2026-12-23; a scan's own metadata wins)
        Columns             = [ordered]@{
            VA1258 = @('Owner')
            VA2108 = @('Principal', 'Role', 'Principal Type', 'Authentication Type')
            VA2129 = @('Module', 'Signing Object', 'Signing Object Owner', 'Signing Object Thumbprint', 'Last Definition Modify Date', 'Signing Object Type')
        }
    }
}

function Get-SISqlVaRecordRoles {
    <# PURE. The fixed roles the grant record carries: db_owner + VA2108's high-impact roles. #>
    @('db_owner') + @((Get-SISqlVaNames).HighImpactRoles)
}

function ConvertTo-SISqlVaHex {
    <# PURE. A SID / thumbprint / hash as one comparable text: '0x' + upper-case hex; '' when it is not hex. A byte[] is
       turned into hex too. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return '' }
    if ($Value -is [byte[]]) { return ('0x' + (($Value | ForEach-Object { $_.ToString('X2') }) -join '')) }
    $h = ("$Value".Trim()) -replace '^0[xX]', ''
    if (-not $h -or $h -notmatch '^[0-9A-Fa-f]+$') { return '' }
    '0x' + $h.ToUpperInvariant()
}

function ConvertTo-SISqlVaModuleKey {
    <# PURE. A module name in one form: 'schema.name' lower-case, from '[cfg].[SupportGrantOpen]' or 'cfg.SupportGrantOpen'. #>
    param([AllowNull()][AllowEmptyString()][string]$Name)
    ("$Name".Trim() -replace '[\[\]]', '').ToLowerInvariant()
}

function Get-SISqlVaProp {
    <# PURE. A property of a hashtable / PSObject / DataRow; $null when missing or DBNull. #>
    param($Object, [string]$Name)
    if ($null -eq $Object) { return $null }
    $v = $null
    if ($Object -is [System.Data.DataRow]) { if ($Object.Table.Columns.Contains($Name)) { $v = $Object[$Name] } }
    elseif ($Object -is [System.Collections.IDictionary]) { if ($Object.Contains($Name)) { $v = $Object[$Name] } }
    else { $p = $Object.PSObject.Properties[$Name]; if ($p) { $v = $p.Value } }
    if ($v -is [System.DBNull]) { return $null }
    $v
}

# =====================================================================================================================
#  THE SCHEMA (the ONE source of the block in sql\si-pro-settings.sql; a test compares them word for word)
# =====================================================================================================================

function Get-SISqlVaSchemaSql {
    <# PURE. The two tables and their write guard: additive, idempotent, touches no existing object. #>
    @'
-- the grant record: what THIS install's database job granted (a fixed-role membership or a signature), per database
IF OBJECT_ID(N'cfg.SqlGrantRecord') IS NULL
CREATE TABLE cfg.SqlGrantRecord (
    RecordId       BIGINT          IDENTITY(1,1) NOT NULL CONSTRAINT PK_SqlGrantRecord PRIMARY KEY,
    DatabaseName   SYSNAME         NOT NULL,
    Kind           NVARCHAR(10)    NOT NULL CONSTRAINT CK_SqlGrantRecord_Kind CHECK (Kind IN (N'role', N'signature')),
    Component      NVARCHAR(32)    NOT NULL CONSTRAINT CK_SqlGrantRecord_Component CHECK (Component IN (N'engine', N'web', N'mcp', N'tagging', N'updater', N'support-signer', N'grant-signer')),
    PrincipalName  SYSNAME         NOT NULL,
    PrincipalSid   VARBINARY(85)   NOT NULL,
    PrincipalType  CHAR(1)         NOT NULL,
    RoleName       SYSNAME         NULL,
    ModuleName     NVARCHAR(260)   NULL,
    CertThumbprint VARBINARY(64)   NULL,
    ModuleSha      VARBINARY(32)   NULL,
    Release        NVARCHAR(32)    NOT NULL,
    RunId          NVARCHAR(128)   NOT NULL,
    GrantedUtc     DATETIME2(0)    NOT NULL CONSTRAINT DF_SqlGrantRecord_GrantedUtc DEFAULT SYSUTCDATETIME(),
    RevokedUtc     DATETIME2(0)    NULL,
    RevokedRunId   NVARCHAR(128)   NULL
);

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'UX_SqlGrantRecord_Active' AND object_id = OBJECT_ID('cfg.SqlGrantRecord'))
CREATE UNIQUE INDEX UX_SqlGrantRecord_Active ON cfg.SqlGrantRecord (DatabaseName, Kind, PrincipalSid, RoleName, ModuleName) WHERE RevokedUtc IS NULL;

-- the live sets of the three checks, as the database job read them (it sees every member); replaced per database per run
IF OBJECT_ID(N'cfg.SqlVaLiveSet') IS NULL
CREATE TABLE cfg.SqlVaLiveSet (
    LiveId         BIGINT          IDENTITY(1,1) NOT NULL CONSTRAINT PK_SqlVaLiveSet PRIMARY KEY,
    DatabaseName   SYSNAME         NOT NULL,
    Kind           NVARCHAR(10)    NOT NULL CONSTRAINT CK_SqlVaLiveSet_Kind CHECK (Kind IN (N'read', N'member', N'signature')),
    RoleName       SYSNAME         NULL,
    PrincipalName  SYSNAME         NULL,
    PrincipalSid   VARBINARY(85)   NULL,
    PrincipalType  CHAR(1)         NULL,
    ModuleName     NVARCHAR(260)   NULL,
    SignerName     SYSNAME         NULL,
    CertThumbprint VARBINARY(64)   NULL,
    ModuleSha      VARBINARY(32)   NULL,
    KeyRemoved     BIT             NULL,
    JitOpen        INT             NULL,
    Release        NVARCHAR(32)    NULL,
    RunId          NVARCHAR(128)   NOT NULL,
    ReadUtc        DATETIME2(0)    NOT NULL CONSTRAINT DF_SqlVaLiveSet_ReadUtc DEFAULT SYSUTCDATETIME()
);

-- only the database owner writes them (the database job, through the SQL admin group): the engine, the web app, the MCP
-- server, asset tagging and the updater (db_datawriter) are refused -- the updater only reads them
EXEC (N'CREATE OR ALTER TRIGGER cfg.TR_SqlGrantRecord_Owner ON cfg.SqlGrantRecord AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    IF ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) = 1 RETURN;
    THROW 51871, N''cfg.SqlGrantRecord: the grant record is written by the database setup job only'', 1;
END');

EXEC (N'CREATE OR ALTER TRIGGER cfg.TR_SqlVaLiveSet_Owner ON cfg.SqlVaLiveSet AFTER INSERT, UPDATE, DELETE AS
BEGIN
    SET NOCOUNT ON;
    IF ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) = 1 RETURN;
    THROW 51872, N''cfg.SqlVaLiveSet: the live sets are written by the database setup job only'', 1;
END');
'@
}

function Get-SISqlVaSchemaFileBlock {
    <# PURE. The block as it stands in sql\si-pro-settings.sql, with its markers. #>
    "-- >>> SQL-VA-BASELINE-1 GRANT RECORD (setup\_shared\SI-SqlVaBaseline.ps1, Get-SISqlVaSchemaSql) -- do not edit by hand`n`n" + (Get-SISqlVaSchemaSql).TrimEnd() + "`n`n-- <<< SQL-VA-BASELINE-1 GRANT RECORD"
}

function Get-SISqlVaDenySql {
    <# PURE. Run by the database job (dbo) in the Pro database: no product role and not the updater's own user may write the
       two tables (the trigger refuses them too). -UpdaterUser: the updater's database user name ('' = left out). #>
    param([AllowEmptyString()][string]$UpdaterUser = '')
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add("IF OBJECT_ID(N'cfg.SqlGrantRecord') IS NOT NULL AND OBJECT_ID(N'cfg.SqlVaLiveSet') IS NOT NULL")
    $l.Add('BEGIN')
    foreach ($t in 'cfg.SqlGrantRecord', 'cfg.SqlVaLiveSet') {
        foreach ($r in 'si_engine', 'si_web', 'si_mcp', 'si_tagging', 'si_templates', 'si_updater') { $l.Add("    IF DATABASE_PRINCIPAL_ID(N'$r') IS NOT NULL DENY INSERT, UPDATE, DELETE ON OBJECT::$t TO [$r];") }
        if ("$UpdaterUser".Trim()) { $u = "$UpdaterUser".Trim().Replace(']', ']]'); $q = "$UpdaterUser".Trim().Replace("'", "''"); $l.Add("    IF DATABASE_PRINCIPAL_ID(N'$q') IS NOT NULL DENY INSERT, UPDATE, DELETE ON OBJECT::$t TO [$u];") }
    }
    $l.Add('END')
    $l.ToArray() -join "`n"
}

# =====================================================================================================================
#  THE DATABASE JOB'S SIDE: the live read, the grant record's change, the one write
# =====================================================================================================================

function Get-SISqlVaLiveSql {
    <# PURE. READ ONLY, in ONE product database: the members of VA2108's roles (its own WHERE, so VA1258 = the db_owner rows)
       and the signed modules (VA2129's own joins), with the SID, the thumbprint, the module text's SHA-256 (line ends ignored:
       the support grant's sign step computes it the same way) and whether the signing certificate's private key is gone. #>
    @'
SET NOCOUNT ON;
SELECT N'member' AS Kind, CAST(USER_NAME(sr.role_principal_id) AS nvarchar(128)) AS RoleName, CAST(USER_NAME(sr.member_principal_id) AS nvarchar(128)) AS PrincipalName,
       CONVERT(varchar(200), sp.sid, 1) AS PrincipalSid, CAST(sp.type AS char(1)) AS PrincipalType,
       CAST(NULL AS nvarchar(260)) AS ModuleName, CAST(NULL AS nvarchar(128)) AS SignerName, CAST(NULL AS varchar(200)) AS CertThumbprint,
       CAST(NULL AS varchar(100)) AS ModuleSha, CAST(NULL AS bit) AS KeyRemoved
  FROM sys.database_role_members AS sr
  JOIN sys.database_principals AS sp ON sp.principal_id = sr.member_principal_id
 WHERE sr.role_principal_id IN (USER_ID('bulkadmin'), USER_ID('db_accessadmin'), USER_ID('db_securityadmin'), USER_ID('db_ddladmin'), USER_ID('db_backupoperator'))
    OR (sr.role_principal_id = USER_ID('db_owner') AND sr.member_principal_id <> USER_ID('dbo'))
UNION ALL
SELECT N'signature', NULL, CAST(dp.name AS nvarchar(128)), CONVERT(varchar(200), dp.sid, 1), CAST(dp.type AS char(1)),
       CAST(QUOTENAME(sc.name) + N'.' + QUOTENAME(oj.name) AS nvarchar(260)), CAST(IIF(ct.certificate_id IS NOT NULL, ct.name, ak.name) AS nvarchar(128)),
       CONVERT(varchar(200), cp.thumbprint, 1),
       CONVERT(varchar(100), HASHBYTES('SHA2_256', REPLACE(OBJECT_DEFINITION(oj.object_id), NCHAR(13), N'')), 1),
       CAST(CASE WHEN ct.certificate_id IS NOT NULL AND ct.pvt_key_encryption_type = 'NA' THEN 1 ELSE 0 END AS bit)
  FROM sys.crypt_properties AS cp
  JOIN sys.objects AS oj ON cp.major_id = oj.object_id
  JOIN sys.schemas AS sc ON oj.schema_id = sc.schema_id
  JOIN sys.sql_modules AS md ON md.object_id = cp.major_id
  LEFT JOIN sys.certificates AS ct ON cp.thumbprint = ct.thumbprint
  LEFT JOIN sys.asymmetric_keys AS ak ON cp.thumbprint = ak.thumbprint
  LEFT JOIN sys.database_principals AS dp ON (ct.sid = dp.sid OR ak.sid = dp.sid)
 WHERE oj.type IN ('P', 'FN', 'TR') AND cp.class_desc = 'OBJECT_OR_COLUMN' AND oj.is_ms_shipped = 0;
'@
}

function Get-SISqlVaJitOpenSql {
    <# PURE. READ ONLY, in ONE product database: the open just-in-time support markers (0 where the support grant is not). #>
    "IF OBJECT_ID(N'cfg.SupportJitMarker') IS NULL SELECT 0 AS JitOpen; ELSE EXEC (N'SELECT COUNT(*) AS JitOpen FROM cfg.SupportJitMarker WHERE ClosedUtc IS NULL');"
}

function Get-SISqlVaActiveSql {
    <# PURE. READ ONLY, in the Pro database: the active grant record rows of ONE database (@Db), hex as text. #>
    @'
IF OBJECT_ID(N'cfg.SqlGrantRecord') IS NOT NULL
SELECT RecordId, DatabaseName, Kind, Component, PrincipalName, CONVERT(varchar(200), PrincipalSid, 1) AS PrincipalSid, PrincipalType, RoleName, ModuleName,
       CONVERT(varchar(200), CertThumbprint, 1) AS CertThumbprint, CONVERT(varchar(100), ModuleSha, 1) AS ModuleSha, Release
  FROM cfg.SqlGrantRecord WHERE DatabaseName = @Db AND RevokedUtc IS NULL;
'@
}

function ConvertFrom-SISqlVaLiveRows {
    <# PURE. Rows of Get-SISqlVaLiveSql -> @{ Members[] = { Role; Name; Sid; Type }; Signatures[] = { Module (key);
       ModuleName; Name; Sid; Type; Signer; Thumbprint; Sha; KeyRemoved } }. #>
    param([object[]]$Rows = @())
    $m = New-Object System.Collections.Generic.List[object]; $s = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows | Where-Object { $null -ne $_ })) {
        $k = [string](Get-SISqlVaProp $r 'Kind')
        if ($k -eq 'member') {
            $m.Add([pscustomobject]@{ Role = [string](Get-SISqlVaProp $r 'RoleName'); Name = [string](Get-SISqlVaProp $r 'PrincipalName'); Sid = (ConvertTo-SISqlVaHex (Get-SISqlVaProp $r 'PrincipalSid')); Type = ([string](Get-SISqlVaProp $r 'PrincipalType')).Trim() })
        } elseif ($k -eq 'signature') {
            $mn = [string](Get-SISqlVaProp $r 'ModuleName')
            $kr = Get-SISqlVaProp $r 'KeyRemoved'
            $s.Add([pscustomobject]@{ Module = (ConvertTo-SISqlVaModuleKey $mn); ModuleName = $mn; Name = [string](Get-SISqlVaProp $r 'PrincipalName'); Sid = (ConvertTo-SISqlVaHex (Get-SISqlVaProp $r 'PrincipalSid'))
                Type = ([string](Get-SISqlVaProp $r 'PrincipalType')).Trim(); Signer = [string](Get-SISqlVaProp $r 'SignerName'); Thumbprint = (ConvertTo-SISqlVaHex (Get-SISqlVaProp $r 'CertThumbprint'))
                Sha = (ConvertTo-SISqlVaHex (Get-SISqlVaProp $r 'ModuleSha')); KeyRemoved = [bool]($kr -and [int]$kr -eq 1) })
        }
    }
    [pscustomobject]@{ Members = $m.ToArray(); Signatures = $s.ToArray() }
}

function Get-SISqlVaSignerItems {
    <# PURE. The product signer of a set of procedures as GRANTED items, from the live read: every procedure signed by ONE
       certificate whose name has the prefix, private key removed; plus, with -Owner, that certificate's user in db_owner.
       Nothing when any procedure is unsigned / signed by another / two signers. #>
    param([Parameter(Mandatory)]$Live, [Parameter(Mandatory)][string[]]$Procedures, [Parameter(Mandatory)][string]$Prefix,
          [Parameter(Mandatory)][string]$Component, [switch]$Owner)
    $want = @($Procedures | ForEach-Object { ConvertTo-SISqlVaModuleKey $_ })
    $sig = @($Live.Signatures | Where-Object { $want -contains $_.Module })
    if (@($want | Where-Object { $w = $_; -not @($sig | Where-Object { $_.Module -eq $w }).Count }).Count) { return @() }
    $ok = @($sig | Where-Object { $_.Signer -like "$Prefix*" -and $_.KeyRemoved -and $_.Sid -and $_.Thumbprint -and $_.Type -eq 'C' })
    if ($ok.Count -ne $sig.Count) { return @() }
    $tp = @($ok | ForEach-Object { $_.Thumbprint } | Select-Object -Unique)
    if ($tp.Count -ne 1) { return @() }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($x in $ok) { $out.Add([pscustomobject]@{ Kind = 'signature'; Component = $Component; Name = $x.Name; Sid = $x.Sid; Type = 'C'; Role = $null; Module = $x.Module; Thumbprint = $x.Thumbprint; Sha = $x.Sha }) }
    if ($Owner) {
        $u = @($Live.Members | Where-Object { $_.Role -eq 'db_owner' -and $_.Sid -eq $ok[0].Sid -and $_.Type -eq 'C' })[0]
        if ($u) { $out.Add([pscustomobject]@{ Kind = 'role'; Component = $Component; Name = $u.Name; Sid = $u.Sid; Type = 'C'; Role = 'db_owner'; Module = $null; Thumbprint = $tp[0]; Sha = $null }) }
    }
    $out.ToArray()
}

function Get-SISqlVaProvenSupportSigner {
    <#
        PURE (3.1.121). The support signer of an EXISTING install: the product signed the four procedures before the grant record
        existed, and an update does not sign again, so no run's plan names it. It is recorded only when the live read PROVES it is
        the product's own signature -- never because the catalog shows it:
          the four procedures are signed by ONE certificate with the product's prefix, private key removed, its user in db_owner;
          each procedure's text is one SecurityInsight released (-Texts: procedure -> SHA-256 list; a change drops a signature);
          that certificate signs nothing else;
          no other member of db_owner is in the database;
          no support session is open (-JitOpen 0; -1 = not read).
        Returns @{ Items[] (as Get-SISqlVaSignerItems); Why } -- Why '' and no items = no product signer there at all.
    #>
    param([Parameter(Mandatory)]$Live, [int]$JitOpen = -1, [hashtable]$Texts = @{})
    $n = Get-SISqlVaNames
    $no = { param($w) [pscustomobject]@{ Items = @(); Why = $w } }
    $want = @($n.SupportProcedures | ForEach-Object { ConvertTo-SISqlVaModuleKey $_ })
    if (-not @($Live.Signatures | Where-Object { $_.Signer -like "$($n.SupportSignerPrefix)*" }).Count) { return (& $no '') }
    $items = @(Get-SISqlVaSignerItems -Live $Live -Procedures $n.SupportProcedures -Prefix $n.SupportSignerPrefix -Component 'support-signer' -Owner)
    if (@($items | Where-Object { $_.Kind -eq 'signature' }).Count -ne $want.Count -or @($items | Where-Object { $_.Kind -eq 'role' }).Count -ne 1) {
        return (& $no 'the four support procedures are not all signed by one certificate of the product with its private key removed')
    }
    $known = @{}; foreach ($k in @($Texts.Keys)) { $known[(ConvertTo-SISqlVaModuleKey $k)] = @($Texts[$k] | ForEach-Object { ConvertTo-SISqlVaHex $_ }) }
    foreach ($i in @($items | Where-Object { $_.Kind -eq 'signature' })) {
        if (-not $i.Sha -or -not $known.ContainsKey($i.Module) -or $known[$i.Module] -notcontains $i.Sha) { return (& $no ('the text of {0} is not one SecurityInsight released' -f $i.Module)) }
    }
    $tp = $items[0].Thumbprint
    if (@($Live.Signatures | Where-Object { $_.Thumbprint -eq $tp -and $want -notcontains $_.Module }).Count) { return (& $no 'its certificate signs something else too') }
    if (@($Live.Members | Where-Object { $_.Role -eq 'db_owner' -and $_.Sid -ne $items[0].Sid }).Count) { return (& $no 'db_owner has another member') }
    if ($JitOpen -gt 0) { return (& $no 'a support session is open') }
    if ($JitOpen -lt 0) { return (& $no 'whether a support session is open was not read') }
    [pscustomobject]@{ Items = $items; Why = '' }
}

function Get-SISqlVaGrantedItems {
    <#
        PURE. What THIS run of the database job granted in ONE database AND reads back: @{ Kind; Component; Name; Sid; Type;
        Role; Module; Thumbprint; Sha }.
          -Expect     Get-SIDbInitExpectations of this run (the principals' roles per database; only planned steps are there)
          -Users      this database's read-back (ConvertFrom-SIDbInitUsers: client id -> @{ Name; Roles })
          -Live       ConvertFrom-SISqlVaLiveRows of this database
          -SupportSigned   the support grant's sign step ran in this database in this run
          -GrantSigned     the signed grant procedure's steps ran in this run (the Pro database only)
        Only the record roles (Get-SISqlVaRecordRoles) -- db_datareader / db_datawriter are not part of any check.
    #>
    param([Parameter(Mandatory)][string]$Database, [object[]]$Expect = @(), [hashtable]$Users = @{}, [Parameter(Mandatory)]$Live,
          [bool]$SupportSigned = $false, [bool]$GrantSigned = $false)
    $n = Get-SISqlVaNames; $rr = Get-SISqlVaRecordRoles
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($e in @($Expect | Where-Object { $_ -and [string]$_.Database -eq $Database -and (@($n.Components) -contains [string]$_.Component) })) {
        $cid = ([string]$e.ClientId).Trim().ToLowerInvariant()
        if (-not $cid -or -not $Users.ContainsKey($cid)) { continue }
        $sid = ConvertTo-SISqlVaHex (Get-SIDbInitSid -ClientId $cid)
        foreach ($role in @($e.Roles | Where-Object { $rr -contains [string]$_ })) {
            if (-not (@($Users[$cid].Roles) -contains $role)) { continue }
            # the catalog must show it too (the same SID in that role)
            $lm = @($Live.Members | Where-Object { $_.Role -eq $role -and $_.Sid -eq $sid })[0]
            if (-not $lm) { continue }
            $out.Add([pscustomobject]@{ Kind = 'role'; Component = [string]$e.Component; Name = $lm.Name; Sid = $sid; Type = $lm.Type; Role = $role; Module = $null; Thumbprint = $null; Sha = $null })
        }
    }
    if ($SupportSigned) { foreach ($x in @(Get-SISqlVaSignerItems -Live $Live -Procedures $n.SupportProcedures -Prefix $n.SupportSignerPrefix -Component 'support-signer' -Owner)) { $out.Add($x) } }
    if ($GrantSigned) { foreach ($x in @(Get-SISqlVaSignerItems -Live $Live -Procedures $n.GrantProcedures -Prefix $n.GrantSignerPrefix -Component 'grant-signer')) { $out.Add($x) } }
    $out.ToArray()
}

function Get-SISqlVaRecordChange {
    <#
        PURE. The grant record's change for ONE database: -Granted (Get-SISqlVaGrantedItems), -Active (rows of Get-SISqlVaActiveSql),
        -Live (ConvertFrom-SISqlVaLiveRows). Returns @{ Insert[] (granted items with no active row); Revoke[] (RecordIds of
        active rows whose membership / signature the catalog no longer shows -- whoever removed it) }. An active row that
        this run did not grant but the catalog still shows STAYS (an earlier release's grant: the updater filters it out
        against this release's rights list, so it stays a finding until it is removed). Never a row from the catalog alone.
    #>
    param([object[]]$Granted = @(), [object[]]$Active = @(), [Parameter(Mandatory)]$Live)
    $ins = New-Object System.Collections.Generic.List[object]; $rev = New-Object System.Collections.Generic.List[long]
    $actKey = @{}
    foreach ($a in @($Active | Where-Object { $null -ne $_ })) {
        $kind = [string](Get-SISqlVaProp $a 'Kind'); $sid = ConvertTo-SISqlVaHex (Get-SISqlVaProp $a 'PrincipalSid')
        $role = [string](Get-SISqlVaProp $a 'RoleName'); $mod = ConvertTo-SISqlVaModuleKey ([string](Get-SISqlVaProp $a 'ModuleName'))
        $tp = ConvertTo-SISqlVaHex (Get-SISqlVaProp $a 'CertThumbprint')
        $present = if ($kind -eq 'role') { [bool]@($Live.Members | Where-Object { $_.Role -eq $role -and $_.Sid -eq $sid }).Count }
                   else { [bool]@($Live.Signatures | Where-Object { $_.Module -eq $mod -and $_.Thumbprint -eq $tp -and $_.Sid -eq $sid }).Count }
        if (-not $present) { $rev.Add([long](Get-SISqlVaProp $a 'RecordId')); continue }
        $actKey[('{0}|{1}|{2}|{3}' -f $kind, $sid, $role, $mod)] = $true
    }
    foreach ($g in @($Granted | Where-Object { $null -ne $_ })) {
        $k = '{0}|{1}|{2}|{3}' -f $g.Kind, $g.Sid, $(if ($g.Kind -eq 'role') { $g.Role } else { '' }), $(if ($g.Kind -eq 'signature') { $g.Module } else { '' })
        if ($actKey.ContainsKey($k)) { continue }
        $actKey[$k] = $true
        $ins.Add($g)
    }
    [pscustomobject]@{ Insert = $ins.ToArray(); Revoke = $rev.ToArray() }
}

function Get-SISqlVaWriteSql {
    <# PURE. The ONE write per database, in the Pro database, in one transaction: revoke (@Revoke: JSON array of ids), insert
       (@Grant: JSON of items), and the live set replaced (@Live: JSON rows incl. the 'read' row). @Db, @Release, @Run. #>
    @'
SET NOCOUNT ON; SET XACT_ABORT ON;
IF OBJECT_ID(N'cfg.SqlGrantRecord') IS NULL OR OBJECT_ID(N'cfg.SqlVaLiveSet') IS NULL
    THROW 51873, N'the grant record tables are not there yet -- the update''s schema step makes them', 1;
BEGIN TRANSACTION;
UPDATE r SET RevokedUtc = SYSUTCDATETIME(), RevokedRunId = @Run
  FROM cfg.SqlGrantRecord AS r JOIN OPENJSON(@Revoke) WITH (Id bigint '$') AS j ON j.Id = r.RecordId
 WHERE r.DatabaseName = @Db AND r.RevokedUtc IS NULL;
INSERT cfg.SqlGrantRecord (DatabaseName, Kind, Component, PrincipalName, PrincipalSid, PrincipalType, RoleName, ModuleName, CertThumbprint, ModuleSha, Release, RunId)
SELECT @Db, g.Kind, g.Component, g.Name, CONVERT(varbinary(85), g.Sid, 1), g.Type, g.Role, g.Module, CONVERT(varbinary(64), NULLIF(g.Thumbprint, ''), 1), CONVERT(varbinary(32), NULLIF(g.Sha, ''), 1), @Release, @Run
  FROM OPENJSON(@Grant) WITH (Kind nvarchar(10), Component nvarchar(32), Name nvarchar(128), Sid varchar(200), Type char(1), Role nvarchar(128), Module nvarchar(260), Thumbprint varchar(200), Sha varchar(100)) AS g;
DELETE cfg.SqlVaLiveSet WHERE DatabaseName = @Db;
INSERT cfg.SqlVaLiveSet (DatabaseName, Kind, RoleName, PrincipalName, PrincipalSid, PrincipalType, ModuleName, SignerName, CertThumbprint, ModuleSha, KeyRemoved, JitOpen, Release, RunId)
SELECT @Db, l.Kind, l.Role, l.Name, CONVERT(varbinary(85), NULLIF(l.Sid, ''), 1), NULLIF(l.Type, ''), l.Module, l.Signer, CONVERT(varbinary(64), NULLIF(l.Thumbprint, ''), 1), CONVERT(varbinary(32), NULLIF(l.Sha, ''), 1), l.KeyRemoved, l.JitOpen, @Release, @Run
  FROM OPENJSON(@Live) WITH (Kind nvarchar(10), Role nvarchar(128), Name nvarchar(128), Sid varchar(200), Type char(1), Module nvarchar(260), Signer nvarchar(128), Thumbprint varchar(200), Sha varchar(100), KeyRemoved bit, JitOpen int) AS l;
COMMIT TRANSACTION;
'@
}

function Get-SISqlVaWriteParams {
    <# PURE. The parameters of Get-SISqlVaWriteSql for ONE database. #>
    param([Parameter(Mandatory)][string]$Database, [Parameter(Mandatory)]$Change, [Parameter(Mandatory)]$Live, [int]$JitOpen = 0,
          [string]$Release = '', [string]$Run = '')
    $g = @(@($Change.Insert) | ForEach-Object { [ordered]@{ Kind = $_.Kind; Component = $_.Component; Name = $_.Name; Sid = $_.Sid; Type = $_.Type; Role = $_.Role; Module = $_.Module; Thumbprint = "$($_.Thumbprint)"; Sha = "$($_.Sha)" } })
    $l = New-Object System.Collections.Generic.List[object]
    $l.Add([ordered]@{ Kind = 'read'; JitOpen = $JitOpen })
    foreach ($m in @($Live.Members)) { $l.Add([ordered]@{ Kind = 'member'; Role = $m.Role; Name = $m.Name; Sid = $m.Sid; Type = $m.Type }) }
    foreach ($s in @($Live.Signatures)) { $l.Add([ordered]@{ Kind = 'signature'; Name = $s.Name; Sid = $s.Sid; Type = $s.Type; Module = $s.Module; Signer = $s.Signer; Thumbprint = $s.Thumbprint; Sha = $s.Sha; KeyRemoved = [bool]$s.KeyRemoved }) }
    $rel = if ($Release) { $Release.Substring(0, [Math]::Min(32, $Release.Length)) } else { 'unknown' }
    @{ Db = $Database; Grant = (ConvertTo-Json -InputObject @($g) -Depth 4 -Compress); Revoke = (ConvertTo-Json -InputObject @(@($Change.Revoke) | ForEach-Object { [long]$_ }) -Compress)
       Live = (ConvertTo-Json -InputObject $l.ToArray() -Depth 4 -Compress); Release = $rel; Run = $(if ($Run) { $Run } else { 'unknown' }) }
}

function Invoke-SISqlVaRecordStep {
    <#
        The database job's step (after its read-back): per database, the live read, the grant record's change and the live set,
        written in the Pro database. -Sql: the job's seam { param($Database, $Query, $Params, $Mode) }. -Granted: database ->
        granted items (Get-SISqlVaGrantedItems). NEVER part of the job's verdict: a failure is a line; the next update records
        again. Returns @{ Lines[]; Databases[] }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][string]$ProDatabase, [string[]]$Databases = @(),
          [Parameter(Mandatory)][scriptblock]$GrantedOf, [string]$Release = '', [string]$Run = '', [AllowEmptyString()][string]$UpdaterUser = '',
          # every text SecurityInsight released of the support procedures (Get-SISupportGrantReleasedSha256): a signer from before the
          # record is recorded when it is proven the product's (Get-SISqlVaProvenSupportSigner); empty = never
          [hashtable]$SupportTexts = @{})
    $lines = New-Object System.Collections.Generic.List[string]; $done = New-Object System.Collections.Generic.List[string]
    $first = { param($e) (("$($e.Exception.Message)" -split "`n")[0]).Trim() }
    try {
        $t = @(& $Sql $ProDatabase "SELECT CASE WHEN OBJECT_ID(N'cfg.SqlGrantRecord') IS NULL OR OBJECT_ID(N'cfg.SqlVaLiveSet') IS NULL THEN 0 ELSE 1 END AS Ready;" @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1
        if ([int](Get-SISqlVaProp $t 'Ready') -ne 1) { $lines.Add('SQL grant record: its tables are not in the Pro database yet -- recorded by the next run after the update''s schema step'); return [pscustomobject]@{ Lines = $lines.ToArray(); Databases = @() } }
        try { $null = & $Sql $ProDatabase (Get-SISqlVaDenySql -UpdaterUser $UpdaterUser) @{} 'nonquery' } catch { $lines.Add(('WARNING: SQL grant record: the write DENYs were not set ({0}) -- the tables'' trigger still refuses every writer but the database owner' -f (& $first $_))) }
        foreach ($d in @(@($ProDatabase) + @($Databases) | Where-Object { $_ } | Select-Object -Unique)) {
            try {
                $live = ConvertFrom-SISqlVaLiveRows -Rows @(& $Sql $d (Get-SISqlVaLiveSql) @{} 'rows' | ForEach-Object { $_ })
                $jit = 0; try { $jit = [int](Get-SISqlVaProp (@(& $Sql $d (Get-SISqlVaJitOpenSql) @{} 'rows' | ForEach-Object { $_ }) | Select-Object -First 1) 'JitOpen') } catch { $jit = -1 }
                $active = @(& $Sql $ProDatabase (Get-SISqlVaActiveSql) @{ Db = $d } 'rows' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
                $granted = @(& $GrantedOf $d $live | Where-Object { $null -ne $_ })
                # 3.1.121: not signed by this run -- the signer of an existing install, when it has no full record yet
                if ($SupportTexts.Count -and -not @($granted | Where-Object { $_.Component -eq 'support-signer' }).Count) {
                    $pv = Get-SISqlVaProvenSupportSigner -Live $live -JitOpen $jit -Texts $SupportTexts
                    $news = @((Get-SISqlVaRecordChange -Granted @($pv.Items) -Active $active -Live $live).Insert)
                    if ($news.Count) { $granted += @($pv.Items); $lines.Add(('SQL grant record: {0}: the support procedures'' signer of an earlier release is proven to be SecurityInsight''s own -- recorded now' -f $d)) }
                    elseif ($pv.Why -and -not @($active | Where-Object { [string](Get-SISqlVaProp $_ 'Component') -eq 'support-signer' }).Count) { $lines.Add(('SQL grant record: {0}: the support procedures'' signer is not recorded ({1}) -- it stays a Defender finding; the next update looks again' -f $d, $pv.Why)) }
                }
                $ch = Get-SISqlVaRecordChange -Granted $granted -Active $active -Live $live
                $null = & $Sql $ProDatabase (Get-SISqlVaWriteSql) (Get-SISqlVaWriteParams -Database $d -Change $ch -Live $live -JitOpen $jit -Release $Release -Run $Run) 'nonquery'
                $done.Add($d)
                $lines.Add(('SQL grant record: {0}: {1} added, {2} marked removed; live sets read ({3} member(s), {4} signed module(s){5})' -f $d, @($ch.Insert).Count, @($ch.Revoke).Count, @($live.Members).Count, @($live.Signatures).Count, $(if ($jit -gt 0) { '; a support session is open' } elseif ($jit -lt 0) { '; the support session state was not read' } else { '' })))
            } catch { $lines.Add(('WARNING: SQL grant record: {0}: not recorded ({1}) -- the next update records it' -f $d, (& $first $_))) }
        }
    } catch { $lines.Add(('WARNING: SQL grant record: not recorded ({0}) -- the next update records it' -f (& $first $_))) }
    [pscustomobject]@{ Lines = $lines.ToArray(); Databases = $done.ToArray() }
}

# =====================================================================================================================
#  THE UPDATER'S SIDE: the bounds, the expected set, the decision per check
# =====================================================================================================================

function Get-SISqlVaRoleTokens {
    <# PURE. From the release's rights list (setup\_shared\si-identity-rights.json, parsed): component -> scope -> the record
       roles its sql-role rights name (the db_* words of each right's value). Scopes: sqldb-si-pro | sqldb-si-identity |
       support-dbs (a right's scope text may name several, ';'-separated). #>
    param([Parameter(Mandatory)]$Rights)
    $rr = Get-SISqlVaRecordRoles
    $out = @{}
    foreach ($i in @($Rights.identities)) {
        $c = [string]$i.role
        foreach ($r in @($i.rights | Where-Object { $_ -and [string]$_.kind -eq 'sql-role' })) {
            $words = @([regex]::Matches([string]$r.value, '\b(db_[a-z]+|bulkadmin)\b') | ForEach-Object { $_.Value } | Where-Object { $rr -contains $_ })
            if (-not $words.Count) { continue }
            foreach ($s in @(([string]$r.scope) -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ -in 'sqldb-si-pro', 'sqldb-si-identity', 'support-dbs' })) {
                if (-not $out.ContainsKey($c)) { $out[$c] = @{} }
                if (-not $out[$c].ContainsKey($s)) { $out[$c][$s] = @() }
                $out[$c][$s] = @(@($out[$c][$s]) + $words | Select-Object -Unique)
            }
        }
    }
    $out
}

function Get-SISqlVaExpectedSet {
    <#
        PURE. The expected set of ONE database: the active record rows (-Record: rows of Get-SISqlVaActiveSql) that fall inside
        the bounds the updater works out itself. A row outside them is IGNORED (counted in Ignored) -- a forged row can never
        widen the set.
          -Identities  component -> SID (hex) of the install's identities, matched by client id over ARM (the updater's read)
          -RoleTokens  Get-SISqlVaRoleTokens of the release's rights list
          -Scopes      the scopes this database is in ('sqldb-si-pro' for the Pro database; 'sqldb-si-identity' + 'support-dbs'
                       for the ledger; 'support-dbs' for another product database)
          -IsPro       the Pro database (the grant signer is expected only there)
        Returns @{ Members[] = { Role; Sid; Component }; Signatures[] = { Module; Thumbprint; Sid; Component }; Ignored }.
    #>
    param([object[]]$Record = @(), [hashtable]$Identities = @{}, [hashtable]$RoleTokens = @{}, [string[]]$Scopes = @(), [bool]$IsPro = $false)
    $n = Get-SISqlVaNames
    $m = New-Object System.Collections.Generic.List[object]; $s = New-Object System.Collections.Generic.List[object]; $ign = 0
    $rows = @($Record | Where-Object { $null -ne $_ } | ForEach-Object {
        [pscustomobject]@{ Kind = [string](Get-SISqlVaProp $_ 'Kind'); Component = [string](Get-SISqlVaProp $_ 'Component'); Name = [string](Get-SISqlVaProp $_ 'PrincipalName')
            Sid = (ConvertTo-SISqlVaHex (Get-SISqlVaProp $_ 'PrincipalSid')); Type = ([string](Get-SISqlVaProp $_ 'PrincipalType')).Trim(); Role = [string](Get-SISqlVaProp $_ 'RoleName')
            Module = (ConvertTo-SISqlVaModuleKey ([string](Get-SISqlVaProp $_ 'ModuleName'))); Thumbprint = (ConvertTo-SISqlVaHex (Get-SISqlVaProp $_ 'CertThumbprint')) } })
    $signerOk = {
        param($comp, $prefix, [string[]]$procs)
        # every one of the product's procedures recorded as signed by ONE certificate with the prefix; returns its SID + thumbprint or $null
        $want = @($procs | ForEach-Object { ConvertTo-SISqlVaModuleKey $_ })
        $sg = @($rows | Where-Object { $_.Kind -eq 'signature' -and $_.Component -eq $comp -and $_.Type -eq 'C' -and $_.Name -like "$prefix*" -and $want -contains $_.Module -and $_.Thumbprint -and $_.Sid })
        $ids = @($sg | ForEach-Object { '{0}|{1}' -f $_.Sid, $_.Thumbprint } | Select-Object -Unique)
        if ($ids.Count -ne 1) { return $null }
        if (@($want | Where-Object { $w = $_; -not @($sg | Where-Object { $_.Module -eq $w }).Count }).Count) { return $null }
        $p = $ids[0] -split '\|'; [pscustomobject]@{ Sid = $p[0]; Thumbprint = $p[1]; Rows = $sg }
    }
    $sup = & $signerOk 'support-signer' $n.SupportSignerPrefix $n.SupportProcedures
    $grs = if ($IsPro) { & $signerOk 'grant-signer' $n.GrantSignerPrefix $n.GrantProcedures } else { $null }
    foreach ($r in $rows) {
        $taken = $false
        if ($r.Kind -eq 'role' -and (@($n.Components) -contains $r.Component)) {
            $want = if ($Identities.ContainsKey($r.Component)) { ConvertTo-SISqlVaHex $Identities[$r.Component] } else { '' }
            $allowed = @(); if ($RoleTokens.ContainsKey($r.Component)) { foreach ($sc in $Scopes) { if ($RoleTokens[$r.Component].ContainsKey($sc)) { $allowed += @($RoleTokens[$r.Component][$sc]) } } }
            if ($want -and $r.Sid -eq $want -and $r.Type -eq 'E' -and $allowed -contains $r.Role) { $m.Add([pscustomobject]@{ Role = $r.Role; Sid = $r.Sid; Component = $r.Component }); $taken = $true }
        } elseif ($r.Kind -eq 'role' -and $r.Component -eq 'support-signer') {
            if ($sup -and $r.Role -eq 'db_owner' -and $r.Type -eq 'C' -and $r.Sid -eq $sup.Sid -and $r.Name -like "$($n.SupportSignerPrefix)*") { $m.Add([pscustomobject]@{ Role = 'db_owner'; Sid = $r.Sid; Component = $r.Component }); $taken = $true }
        } elseif ($r.Kind -eq 'signature' -and $r.Component -eq 'support-signer') {
            if ($sup -and @($sup.Rows | Where-Object { $_.Module -eq $r.Module -and $_.Sid -eq $r.Sid }).Count) { $s.Add([pscustomobject]@{ Module = $r.Module; Thumbprint = $r.Thumbprint; Sid = $r.Sid; Component = $r.Component }); $taken = $true }
        } elseif ($r.Kind -eq 'signature' -and $r.Component -eq 'grant-signer') {
            if ($grs -and @($grs.Rows | Where-Object { $_.Module -eq $r.Module -and $_.Sid -eq $r.Sid }).Count) { $s.Add([pscustomobject]@{ Module = $r.Module; Thumbprint = $r.Thumbprint; Sid = $r.Sid; Component = $r.Component }); $taken = $true }
        }
        if (-not $taken) { $ign++ }
    }
    [pscustomobject]@{ Members = $m.ToArray(); Signatures = $s.ToArray(); Ignored = $ign }
}

function ConvertFrom-SISqlVaLiveSetRows {
    <# PURE. Rows of cfg.SqlVaLiveSet for ONE database (hex as text, see Get-SISqlVaLiveSetSql) -> @{ Read; ReadUtc; JitOpen;
       Members[]; Signatures[] } in the shape of ConvertFrom-SISqlVaLiveRows. Read = $false when there is no 'read' row. #>
    param([object[]]$Rows = @())
    $rows = @($Rows | Where-Object { $null -ne $_ })
    $rd = @($rows | Where-Object { [string](Get-SISqlVaProp $_ 'Kind') -eq 'read' })[0]
    $live = ConvertFrom-SISqlVaLiveRows -Rows @($rows | ForEach-Object {
        @{ Kind = Get-SISqlVaProp $_ 'Kind'; RoleName = Get-SISqlVaProp $_ 'RoleName'; PrincipalName = Get-SISqlVaProp $_ 'PrincipalName'; PrincipalSid = Get-SISqlVaProp $_ 'PrincipalSid'
           PrincipalType = Get-SISqlVaProp $_ 'PrincipalType'; ModuleName = Get-SISqlVaProp $_ 'ModuleName'; SignerName = Get-SISqlVaProp $_ 'SignerName'
           CertThumbprint = Get-SISqlVaProp $_ 'CertThumbprint'; ModuleSha = Get-SISqlVaProp $_ 'ModuleSha'; KeyRemoved = Get-SISqlVaProp $_ 'KeyRemoved' } })
    $ru = $null; $j = $null
    if ($rd) { $ru = Get-SISqlVaProp $rd 'ReadUtc'; $j = Get-SISqlVaProp $rd 'JitOpen' }
    [pscustomobject]@{ Read = [bool]$rd; ReadUtc = $ru; JitOpen = $(if ($null -ne $j) { [int]$j } else { -1 }); Members = $live.Members; Signatures = $live.Signatures }
}

function Get-SISqlVaLiveSetSql {
    <# PURE. READ ONLY, in the Pro database: the live set rows of ONE database (@Db), hex as text. #>
    @'
IF OBJECT_ID(N'cfg.SqlVaLiveSet') IS NOT NULL
SELECT Kind, RoleName, PrincipalName, CONVERT(varchar(200), PrincipalSid, 1) AS PrincipalSid, PrincipalType, ModuleName, SignerName,
       CONVERT(varchar(200), CertThumbprint, 1) AS CertThumbprint, CONVERT(varchar(100), ModuleSha, 1) AS ModuleSha, KeyRemoved, JitOpen, ReadUtc
  FROM cfg.SqlVaLiveSet WHERE DatabaseName = @Db;
'@
}

function Get-SISqlVaDatabasesSql {
    <# PURE. READ ONLY, in the Pro database: the databases the grant record / live sets name. #>
    "IF OBJECT_ID(N'cfg.SqlVaLiveSet') IS NOT NULL SELECT DISTINCT DatabaseName FROM cfg.SqlVaLiveSet WHERE Kind = N'read';"
}

function Get-SISqlVaColumnIndex {
    <# PURE. The position of each key column of a check in a scan / baseline row: -Columns (the rule metadata's columnNames,
       or the check's known columns). Returns a hashtable name -> index; a missing key column = $null (the check is skipped). #>
    param([Parameter(Mandatory)][string]$Check, [string[]]$Columns = @())
    $cols = if (@($Columns | Where-Object { $_ }).Count) { @($Columns) } else { @((Get-SISqlVaNames).Columns[$Check]) }
    $need = switch ($Check) { 'VA1258' { @('Owner') } 'VA2108' { @('Principal', 'Role') } 'VA2129' { @('Module', 'Signing Object Thumbprint') } default { @() } }
    $ix = @{}
    foreach ($k in $need) { $i = [array]::IndexOf([string[]]@($cols | ForEach-Object { "$_" }), $k); if ($i -lt 0) { return $null }; $ix[$k] = $i }
    $ix
}

function Get-SISqlVaRowKey {
    <# PURE. The key of ONE scan / baseline row, matched to ONE live entry (by name, then the live SID): VA1258 'db_owner|<sid>';
       VA2108 '<role>|<sid>'; VA2129 '<module>|<thumbprint>'. '' when the row is not exactly one live entry. #>
    param([Parameter(Mandatory)][string]$Check, [AllowNull()][object[]]$Row = @(), [Parameter(Mandatory)][hashtable]$Index, [Parameter(Mandatory)]$Live)
    $cell = { param($k) $r = @($Row); $i = $Index[$k]; if ($null -eq $i -or $i -ge $r.Count) { '' } else { ("$($r[$i])").Trim() } }
    switch ($Check) {
        'VA1258' { $nm = & $cell 'Owner'; $hit = @($Live.Members | Where-Object { $_.Role -eq 'db_owner' -and $_.Name -ceq $nm }); if ($nm -and $hit.Count -eq 1) { return ('db_owner|' + $hit[0].Sid) } }
        'VA2108' { $nm = & $cell 'Principal'; $ro = & $cell 'Role'; $hit = @($Live.Members | Where-Object { $_.Role -eq $ro -and $_.Name -ceq $nm }); if ($nm -and $ro -and $hit.Count -eq 1) { return ('{0}|{1}' -f $ro, $hit[0].Sid) } }
        'VA2129' { $md = ConvertTo-SISqlVaModuleKey (& $cell 'Module'); $tp = ConvertTo-SISqlVaHex (& $cell 'Signing Object Thumbprint'); $hit = @($Live.Signatures | Where-Object { $_.Module -eq $md -and $_.Thumbprint -eq $tp }); if ($md -and $tp -and $hit.Count -eq 1) { return ('{0}|{1}' -f $md, $tp) } }
    }
    ''
}

function Get-SISqlVaKeys {
    <# PURE. The keys of one check from a live set (-Live) or an expected set (-Expected): the same key shapes as Get-SISqlVaRowKey. #>
    param([Parameter(Mandatory)][string]$Check, $Live, $Expected)
    $src = if ($Expected) { $Expected } else { $Live }
    switch ($Check) {
        'VA1258' { return @(@($src.Members) | Where-Object { $_ -and $_.Role -eq 'db_owner' } | ForEach-Object { 'db_owner|' + $_.Sid } | Select-Object -Unique) }
        'VA2108' { return @(@($src.Members) | Where-Object { $_ } | ForEach-Object { '{0}|{1}' -f $_.Role, $_.Sid } | Select-Object -Unique) }
        'VA2129' { return @(@($src.Signatures) | Where-Object { $_ } | ForEach-Object { '{0}|{1}' -f $_.Module, $_.Thumbprint } | Select-Object -Unique) }
    }
    @()
}

function Test-SISqlVaSameSet {
    <# PURE. Two key sets equal, both ways. #>
    param([object[]]$Left = @(), [object[]]$Right = @())
    $l = @($Left | Where-Object { "$_" } | ForEach-Object { "$_" } | Select-Object -Unique); $r = @($Right | Where-Object { "$_" } | ForEach-Object { "$_" } | Select-Object -Unique)
    (-not @($l | Where-Object { $r -notcontains $_ }).Count) -and (-not @($r | Where-Object { $l -notcontains $_ }).Count)
}

function ConvertTo-SISqlVaRows {
    <# PURE. A scan's queryResults / a baseline's results -> rows as string arrays, unchanged in order and text. ALWAYS call
       it inside @( ): the rows are written one by one (a single row assigned without @( ) would be its cells). #>
    param([AllowNull()]$Rows)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Rows)) { if ($null -eq $r) { continue }; $out.Add([string[]]@(@($r) | ForEach-Object { "$_" })) }
    $out.ToArray()
}

function Get-SISqlVaCheckDecision {
    <#
        PURE. ONE check of ONE database: record | narrow | delete | none, with the rows to write and a plain reason.
          -ScanResult    the scan result's properties (queryResults, ruleMetadata) or $null (not read)
          -Baseline      the current baseline's rows (string arrays) or @() (none)
          -Live / -Expected   the live set (ConvertFrom-SISqlVaLiveSetRows) and the expected set (Get-SISqlVaExpectedSet)
          -Blocked       a run-wide reason nothing may be RECORDED (stale, a support session open ...): narrowing still runs
        record: every scan row is exactly one live entry, scan = live = expected (both ways), and not already the baseline.
        narrow: the baseline holds a row that is not (any more) an expected entry -> the rows still expected (delete: none left).
        A narrowing only ever takes rows away: it can show a finding again, never hide one.
        Returns @{ Check; Action; Rows; Reason; Count }.
    #>
    param([Parameter(Mandatory)][string]$Check, $ScanResult, [object[]]$Baseline = @(), [Parameter(Mandatory)]$Live, [Parameter(Mandatory)]$Expected, [string]$Blocked = '',
          # the current baseline is the one THIS step wrote last (its rows' hash = the one recorded) -- a baseline someone else
          # set (the customer's own decision) is never replaced or narrowed: left as it is, said
          [bool]$Owned = $true)
    $res = { param($a, $rows, $why) [pscustomobject]@{ Check = $Check; Action = $a; Rows = @($rows); Reason = $why; Count = @($rows).Count } }
    $cols = @(); if ($ScanResult -and $ScanResult.ruleMetadata -and $ScanResult.ruleMetadata.queryCheck) { $cols = @($ScanResult.ruleMetadata.queryCheck.columnNames) }
    $ix = Get-SISqlVaColumnIndex -Check $Check -Columns $cols
    if (-not $ix) { return (& $res 'none' @() 'the check''s columns are not the known ones -- nothing written') }
    $exp = @(Get-SISqlVaKeys -Check $Check -Expected $Expected)
    $base = @(ConvertTo-SISqlVaRows -Rows $Baseline)
    if ($base.Count -and -not $Owned) { return (& $res 'none' @() 'its baseline was set by someone else (not by this install''s updater) -- left as it is') }
    # 1. RECORD (only when not blocked): scan = live = expected, every scan row one live entry
    $recordWhy = ''
    if ($Blocked) { $recordWhy = $Blocked }
    elseif (-not $ScanResult) { $recordWhy = 'the newest scan''s result was not read' }
    else {
        $scan = @(ConvertTo-SISqlVaRows -Rows $ScanResult.queryResults)
        $keys = @(); $bad = 0
        foreach ($r in $scan) { $k = Get-SISqlVaRowKey -Check $Check -Row $r -Index $ix -Live $Live; if ($k) { $keys += $k } else { $bad++ } }
        $liveKeys = @(Get-SISqlVaKeys -Check $Check -Live $Live)   # not $live: names ignore case, and step 2 needs the live set itself
        if (-not $scan.Count) { $recordWhy = 'the newest scan has no rows for this check' }
        elseif ($bad) { $recordWhy = ('{0} scan row(s) are not exactly one entry of the live set' -f $bad) }
        elseif ($keys.Count -ne @($keys | Select-Object -Unique).Count) { $recordWhy = 'two scan rows are the same live entry' }
        elseif (-not (Test-SISqlVaSameSet $keys $liveKeys)) { $recordWhy = 'the newest scan and the live set differ (a scan from before the last change: the next scan decides)' }
        elseif (-not (Test-SISqlVaSameSet $liveKeys $exp)) { $recordWhy = ('the live set holds {0} entr(ies) that are not this install''s own grants, or misses one -- they stay Defender findings' -f (@($liveKeys | Where-Object { $exp -notcontains $_ }).Count + @($exp | Where-Object { $liveKeys -notcontains $_ }).Count)) }
        else {
            $same = $base.Count -eq $scan.Count -and (Test-SISqlVaSameSet @($base | ForEach-Object { $_ -join "`t" }) @($scan | ForEach-Object { $_ -join "`t" }))
            if ($same) { return (& $res 'none' @() 'already the baseline') }
            return (& $res 'record' $scan ('exact match: {0} entr(ies), all this install''s own grants' -f $scan.Count))
        }
    }
    # 2. NARROW: a baseline row that is not an expected entry (by the live set's name -> SID) is taken out
    if ($base.Count) {
        $keep = @($base | Where-Object { $k = Get-SISqlVaRowKey -Check $Check -Row $_ -Index $ix -Live $Live; $k -and $exp -contains $k })
        if ($keep.Count -lt $base.Count) {
            if (-not $keep.Count) { return (& $res 'delete' @() ('the baseline holds {0} row(s) that are no longer this install''s own grants -- removed' -f $base.Count)) }
            return (& $res 'narrow' $keep ('the baseline holds {0} row(s) that are no longer this install''s own grants -- taken out' -f ($base.Count - $keep.Count)))
        }
    }
    & $res 'none' @() $recordWhy
}

function ConvertTo-SISqlVaBaselineBody {
    <# PURE. The ONE-RULE baseline body (Database Sql Vulnerability Assessment Rule Baselines, PUT): the rows unchanged. #>
    param([object[]]$Rows = @())
    [ordered]@{ properties = [ordered]@{ latestScan = $false; results = @(ConvertTo-SISqlVaRows -Rows $Rows) } }
}

function Get-SISqlVaAuditText {
    <# PURE. The audit row's text: the database, the check, the action, the release, the scan, and the entries as role +
       component + a short SID (never a person's name). #>
    param([Parameter(Mandatory)][string]$Database, [Parameter(Mandatory)]$Decision, $Expected, [string]$Version = '', [string]$ScanId = '')
    $who = @()
    if ($Expected) {
        if ($Decision.Check -eq 'VA2129') { $who = @(@($Expected.Signatures) | ForEach-Object { '{0} by {1}' -f $_.Module, $_.Component }) }
        else { $who = @(@($Expected.Members) | Where-Object { $Decision.Check -ne 'VA1258' -or $_.Role -eq 'db_owner' } | ForEach-Object { $sid = "$($_.Sid)"; '{0} {1} ({2})' -f $_.Component, $_.Role, $(if ($sid.Length -gt 12) { $sid.Substring(0, 12) + '...' } else { $sid }) }) }
    }
    $t = '{0} {1}: {2} ({3} row(s)); release {4}; scan {5}; expected: {6}' -f $Database, $Decision.Check, $Decision.Action, $Decision.Count, $(if ($Version) { $Version } else { '-' }), $(if ($ScanId) { $ScanId } else { '-' }), $(if ($who.Count) { $who -join ', ' } else { 'none' })
    if ($t.Length -gt 1000) { $t = $t.Substring(0, 997) + '...' }
    $t
}

function Get-SISqlVaRowsHash {
    <# PURE. The SHA-256 (hex, 64) of a set of rows, order-free: what the updater wrote, so it knows a baseline is still its own. #>
    param([object[]]$Rows = @())
    [string[]]$lines = @(@(ConvertTo-SISqlVaRows -Rows $Rows) | ForEach-Object { $_ -join "`t" })
    [Array]::Sort($lines, [StringComparer]::Ordinal)
    $t = $lines -join "`n"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { (($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t)) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
}

function Get-SISqlVaStateName { <# PURE. The updater's own row in cfg.InstallState: '<database>|<check>' -> the hash of the rows it wrote. #> 'SqlVaBaseline' }

function Get-SISqlVaStateReadSql { <# PURE. READ ONLY. #> "IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL SELECT Value FROM cfg.InstallState WHERE Name = N'$(Get-SISqlVaStateName)';" }

function Get-SISqlVaStateWriteSql {
    <# PURE. The updater's row written or replaced (@Value, @Version, @By). #>
    $n = Get-SISqlVaStateName
    @"
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WHERE Name = N'$n')
        UPDATE cfg.InstallState SET Value = @Value, [Version] = @Version, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'$n';
    ELSE INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'$n', @Value, @Version, @By);
END
"@
}

function ConvertFrom-SISqlVaState {
    <# PURE. The row's value -> hashtable '<database>|<check>' -> hash ('' / unreadable = empty). #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    $h = @{}
    if (-not "$Value".Trim()) { return $h }
    try { $o = "$Value" | ConvertFrom-Json -ErrorAction Stop } catch { return $h }
    foreach ($p in @($o.PSObject.Properties)) { if ("$($p.Value)" -match '^[0-9a-f]{64}$') { $h[$p.Name] = "$($p.Value)" } }
    $h
}

function Get-SISqlVaScopes {
    <# PURE. The rights-list scopes a database is in: the Pro database 'sqldb-si-pro'; the ledger 'sqldb-si-identity' and
       'support-dbs'; any other product database 'support-dbs'. #>
    param([Parameter(Mandatory)][string]$Database, [string]$ProDatabase = 'sqldb-si-pro', [string]$LedgerDatabase = 'sqldb-si-identity')
    if ($Database -ieq $ProDatabase) { return @('sqldb-si-pro') }
    if ($Database -ieq $LedgerDatabase) { return @('sqldb-si-identity', 'support-dbs') }
    @('support-dbs')
}
