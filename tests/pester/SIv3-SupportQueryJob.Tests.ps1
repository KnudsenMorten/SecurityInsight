#Requires -Version 7.4
<#
    #1637 (framework PRIVATE-SUPPORT-READ-1 v2, point 10) -- caj-si-support-query, ONE EXECUTION (engine\support-query\
    SI-SupportQueryJob.ps1, container\Start-SISupportQuery.ps1), with Invardia's vendored helper itself:
      * the pack's SHA-256 is a BUILD-TIME LITERAL in the job script and matches the file; Invardia's base URL is a literal too;
      * THE INSTALL VALUES AND THE CONSENT come from SQL (the view v_support_query_install, its text checked against the pack),
        never from the environment: an env that sets the consent or the install ids changes nothing; a missing row refuses;
      * the environment only says how to reach SQL and the queue;
      * no Support app recorded: the request is NOT taken; otherwise one message taken and deleted BEFORE it is handled;
      * end to end through the real helper: with the shipped 1.0.3 keys a request under a kid Invardia did not pin is refused
        'keyId'; with test keys another install's request is refused 'scope'; the log never carries a row value, a token or
        the request; a helper that pins no key (its key file missing or changed) is said in one line.
    NO EMOJI IN THIS FILE.
#>

BeforeAll {
    $script:Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
    . (Join-Path $script:Root 'engine\_shared\vendor\support-query\SupportQuery.ps1')
    . (Join-Path $script:Root 'engine\support-query\SI-SupportQueryJob.ps1')
    $script:Entry = [IO.File]::ReadAllText((Join-Path $script:Root 'container\Start-SISupportQuery.ps1'))
    $script:PackPath = Join-Path $script:Root 'engine\support-query\si-support-query-pack.json'
    $script:PackSha = [regex]::Match($script:Entry, "(?m)^\`$PackSha256 = '([0-9a-f]{64})'").Groups[1].Value
    $script:EnvId = 'dddddddd-0000-0000-0000-00000000000d'; $script:InstId = 'eeeeeeee-0000-0000-0000-00000000000e'; $script:App = 'cccccccc-0000-0000-0000-00000000000c'
    $script:JobCfg = Read-SISupportQueryJobInput -Env @{ SI_SQ_CLIENT_ID = '11111111-2222-3333-4444-555555555555'; SI_SQ_SQL_SERVER = 'server.database.windows.net'; SI_SQ_SQL_DATABASE = 'sqldb-si-pro'; SI_SQ_STORAGE_ACCOUNT = 'stsitest01' }
    $script:GoodRow = @{ productId = 'si'; environmentId = $script:EnvId; installId = $script:InstId; jobName = 'caj-si-support-query'; supportLevel = 'troubleshoot'; supportLevelAt = '2026-12-10T10:00:00Z'; supportAppId = $script:App }

    # THE KEYS, the helper's own way: the getter redefined in THIS scope (the shipped file has no override path)
    $script:supportKey = [System.Security.Cryptography.RSA]::Create(2048)
    $script:supportKid = 'https://kv-test.vault.azure.net/keys/support-request/1'
    $script:updateKey = [System.Security.Cryptography.RSA]::Create(2048)
    $script:shippedPinned = ${function:Get-SupportQueryPinnedKey}
    # Shipped = the REAL keys of the vendored support-signing-keys.json (the shipped getter); Problem = a getter that pins no key
    $script:keyMode = @{ Shipped = $true; Problem = $null }
    function Get-SupportQueryPinnedKey {
        if ($keyMode.Problem) { return [ordered]@{ SupportRequestKeyId = 'PLACEHOLDER-no-valid-key-file'; SupportRequestKeyPem = ''; SupportChangeKeyIds = @(); SupportChangeKeyPems = @(); UpdateKeyIds = @(); UpdateKeyPems = @(); KeyFileProblem = $keyMode.Problem } }
        if ($keyMode.Shipped) { return (& $shippedPinned) }
        return [ordered]@{ SupportRequestKeyId = $supportKid; SupportRequestKeyPem = $supportKey.ExportSubjectPublicKeyInfoPem(); UpdateKeyIds = @('https://kv-test.vault.azure.net/keys/update-signing/1'); UpdateKeyPems = @($updateKey.ExportSubjectPublicKeyInfoPem()) }
    }
    function script:New-Request([hashtable]$Env = @{}) {
        $now = [DateTimeOffset]::UtcNow
        $fmt = { param($t) $t.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [cultureinfo]::InvariantCulture) }
        $e = [ordered]@{ schema = 'invardia.support-query/1'; requestId = [guid]::NewGuid().ToString('D'); product = 'si'; environmentId = $script:EnvId
            installId = $script:InstId; jobName = 'caj-si-support-query'; query = 'run.last'; params = @{}; reason = 'ticket check'; ticket = 'SUP-1042'
            consentRequired = 'metadata'; issuedAt = (& $fmt $now.AddMinutes(-1)); expiresAt = (& $fmt $now.AddMinutes(10))
            nonce = [Convert]::ToHexString([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(16)).ToLowerInvariant() }
        foreach ($k in $Env.Keys) { $e[$k] = $Env[$k] }
        $bytes = [Text.Encoding]::UTF8.GetBytes(($e | ConvertTo-Json -Compress -Depth 6))
        $sig = $script:supportKey.SignData($bytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
        [pscustomobject]@{ Id = $e.requestId; Text = (@{ envelopeB64 = [Convert]::ToBase64String($bytes); signature = [Convert]::ToBase64String($sig); keyId = $script:supportKid } | ConvertTo-Json -Compress) }
    }
    # one execution with fakes around the real helper. -Row: what the install view answers ($null = no row); -Invoke: a fake helper
    function script:Invoke-Run([string]$Text, [switch]$NoMessage, $JobInput = $script:JobCfg, [scriptblock]$Invoke, $Row = $script:GoodRow, [switch]$NoSql) {
        $st = @{ Text = $Text; NoMessage = [bool]$NoMessage; Row = $Row; NoSql = [bool]$NoSql; Log = (New-Object System.Collections.Generic.List[string]); Order = (New-Object System.Collections.Generic.List[string]); Posted = $null }
        $script:RunState = $st
        $a = @{ JobInput = $JobInput; PackPath = $script:PackPath; PackSha256 = $script:PackSha
            Receive = { $script:RunState.Order.Add('receive'); if ($script:RunState.NoMessage) { return $null }; [pscustomobject]@{ MessageId = 'm1'; PopReceipt = 'p1'; MessageText = $script:RunState.Text } }
            Remove = { param($m) $script:RunState.Order.Add('remove:' + $m.MessageId) }
            # a stand-in for the open connection (the install read is faked by -ReadInstall; nothing else uses it here)
            OpenSql = { $script:RunState.Order.Add('opensql'); if ($script:RunState.NoSql) { return $null }; $null }
            ReadInstall = { param($Seam, $Pack) $script:RunState.Order.Add('install'); ConvertFrom-SISupportQueryInstallRow -Row $script:RunState.Row }
            Token = { param($Aud, $Cid) $script:RunState.Order.Add('token:' + $Aud + ':' + $Cid); 'TOKEN-VALUE-XYZ' }
            Post = { param($o, $t) $script:RunState.Order.Add('post'); $script:RunState.Posted = $o }
            Log = { param($m) $script:RunState.Log.Add([string]$m) } }
        if ($Invoke) { $a.Invoke = $Invoke }
        $st.Code = Invoke-SISupportQueryJob @a
        $st
    }
    # the job reads the install values only with a database session: the tests give it one through a fake connection
    function script:New-FakeConn { $c = [pscustomobject]@{ State = 'Open' }; $c | Add-Member -MemberType ScriptMethod -Name CreateCommand -Value { throw 'no command in this test' }; $c | Add-Member -MemberType ScriptMethod -Name Dispose -Value { }; $c }
}

Describe 'the build-time literals' -Tag 'none' {
    It 'the pack''s SHA-256 is a literal in the job script that matches the shipped file; the pack reads and names the install view' {
        $script:PackSha | Should -Match '^[0-9a-f]{64}$'
        (Get-FileHash -LiteralPath $script:PackPath -Algorithm SHA256).Hash.ToLowerInvariant() | Should -BeExactly $script:PackSha
        $p = Read-SupportQueryPack -Path $script:PackPath -Sha256 $script:PackSha
        $q = Get-SupportQueryPackQuery -Pack $p -Name 'install.current'
        $q['view'] | Should -Be 'v_support_query_install'
        [IO.File]::ReadAllText((Join-Path $script:Root 'engine\support-query\.gitattributes')) | Should -Match '(?m)^\*\.json\s+-text'
    }
    It 'Invardia''s base URL is an https literal; the job script reads no environment itself' {
        $script:Entry | Should -Match "(?m)^\`$BaseUrl = 'https://invardia\.com'$"
        $script:Entry | Should -Not -Match '(?i)\$env:|GetEnvironmentVariable'
        $script:Entry | Should -Match 'jobs/write' -Because 'the header names who can still change the job'
    }
}

Describe 'the install values come from SQL, never from the environment (framework point 10)' {
    It 'the environment holds only how to reach SQL and the queue; consent / install values there are not even read' {
        $script:JobCfg.Ok | Should -BeTrue
        @($script:JobCfg.PSObject.Properties.Name | Sort-Object) | Should -Be @('Account', 'ClientId', 'Database', 'Ok', 'Server', 'Why')
        $j = [IO.File]::ReadAllText((Join-Path $script:Root 'engine\support-query\SI-SupportQueryJob.ps1'))
        $j | Should -Not -Match "SI_SQ_(CONSENT|INSTALL_ID|ENVIRONMENT_ID|SUPPORT_APP_ID)"
        $script:JobCfg.Server | Should -Be 'server.database.windows.net'
    }
    It 'the SQL server must be an Azure SQL host (its own DNS suffix): a bare name or another host starts nothing' {
        $base = @{ SI_SQ_CLIENT_ID = '11111111-2222-3333-4444-555555555555'; SI_SQ_SQL_DATABASE = 'sqldb-si-pro'; SI_SQ_STORAGE_ACCOUNT = 'stsitest01' }
        foreach ($ok in 'server.database.windows.net', 'server.database.usgovcloudapi.net', 'server.database.chinacloudapi.cn') {
            $e = $base.Clone(); $e.SI_SQ_SQL_SERVER = $ok; (Read-SISupportQueryJobInput -Env $e).Ok | Should -BeTrue -Because $ok
        }
        foreach ($bad in 'sql-si-test', 'evil.example.com', 'server.database.windows.net.evil.io', 'x.server.database.windows.net', 'server.database.windows.net:1433', '') {
            $e = $base.Clone(); $e.SI_SQ_SQL_SERVER = $bad
            $r = Read-SISupportQueryJobInput -Env $e
            $r.Ok | Should -BeFalse -Because "'$bad'"
        }
    }
    It 'an env override of the consent or the install ids changes nothing: the helper gets the view''s values' {
        foreach ($k in 'SI_SQ_CONSENT', 'SI_SQ_INSTALL_ID', 'SI_SQ_ENVIRONMENT_ID', 'SI_SQ_SUPPORT_APP_ID') { [Environment]::SetEnvironmentVariable($k, 'ffffffff-0000-0000-0000-00000000000f') }
        try {
            $cfg = Read-SISupportQueryJobInput -Env @{ SI_SQ_CLIENT_ID = '11111111-2222-3333-4444-555555555555'; SI_SQ_SQL_SERVER = 'server.database.windows.net'; SI_SQ_SQL_DATABASE = 'sqldb-si-pro'; SI_SQ_STORAGE_ACCOUNT = 'stsitest01'; SI_SQ_CONSENT = 'troubleshoot'; SI_SQ_INSTALL_ID = 'ffffffff-0000-0000-0000-00000000000f' }
            $inv = { param([hashtable]$A) $script:SeenInstall = $A.Install; $script:SeenConsent = $A.ConsentLevel; [pscustomobject]@{ RequestId = 'r-1'; Refused = 'scope'; Mode = 'inline'; Body = @{}; Trusted = $false } }
            $row = $script:GoodRow.Clone(); $row.supportLevel = 'read'
            $r = Invoke-Run -Text '{}' -JobInput $cfg -Invoke $inv -Row $row
            $script:SeenInstall.installId | Should -Be $script:InstId; $script:SeenInstall.environmentId | Should -Be $script:EnvId
            $script:SeenConsent | Should -Be 'metadata' -Because 'the view''s level read, never the environment''s troubleshoot'
            @($r.Order) | Should -Contain ('token:{0}:11111111-2222-3333-4444-555555555555' -f $script:App)
        } finally { foreach ($k in 'SI_SQ_CONSENT', 'SI_SQ_INSTALL_ID', 'SI_SQ_ENVIRONMENT_ID', 'SI_SQ_SUPPORT_APP_ID') { [Environment]::SetEnvironmentVariable($k, $null) } }
    }
    It 'a missing install row (or a value not of its shape) leaves the values EMPTY and the job refuses' {
        $e = ConvertFrom-SISupportQueryInstallRow -Row $null
        $e.Ok | Should -BeFalse; $e.Install.installId | Should -Be ''; $e.Consent | Should -Be ''; $e.SupportAppId | Should -Be ''
        $bad = ConvertFrom-SISupportQueryInstallRow -Row @{ productId = 'pim'; environmentId = 'x'; installId = 'y'; jobName = 'caj-other'; supportLevel = 'admin'; supportAppId = $script:App }
        $bad.Ok | Should -BeFalse; $bad.Why | Should -Match 'the product, the Invardia environment, the install id, the job name'; $bad.Consent | Should -Be ''
        # no install id recorded (the app is): the request is taken and REFUSED by the helper -- nothing read
        $script:keyMode.Shipped = $false
        try {
            $row = $script:GoodRow.Clone(); $row.installId = $null
            $q = New-Request
            $r = Invoke-Run -Text $q.Text -Row $row
            $r.Posted.Refused | Should -Be 'scope'; $r.Posted.Trusted | Should -BeFalse
            ($r.Log -join ' ') | Should -Match 'install''s own values could not be read \(not recorded: the install id\)'
        } finally { $script:keyMode.Shipped = $true }
    }
    It 'the consent mapping: none off, read metadata, troubleshoot / setup troubleshoot, anything else empty' {
        ConvertTo-SISupportQueryConsent 'none' | Should -Be 'off'; ConvertTo-SISupportQueryConsent 'read' | Should -Be 'metadata'
        ConvertTo-SISupportQueryConsent 'troubleshoot' | Should -Be 'troubleshoot'; ConvertTo-SISupportQueryConsent 'setup' | Should -Be 'troubleshoot'
        ConvertTo-SISupportQueryConsent 'admin' | Should -Be ''
    }
}

Describe 'one execution' {
    It 'no Support app recorded: the request is NOT taken (nothing could be answered), exit 0' {
        $row = $script:GoodRow.Clone(); $row.supportAppId = $null
        $r = Invoke-Run -Text '{}' -Row $row
        $r.Code | Should -Be 0
        @($r.Order) | Should -Not -Contain 'receive'
        ($r.Log -join ' ') | Should -Match 'no request is taken'
    }
    It 'no message: nothing else happens, exit 0' {
        $r = Invoke-Run -NoMessage
        $r.Code | Should -Be 0; @($r.Order)[-1] | Should -Be 'receive'
    }
    It 'the install is read first, the message is deleted BEFORE it is handled, the outcome posted to the recorded app''s audience' {
        $inv = { param([hashtable]$A) $script:RunState.Order.Add('invoke'); [pscustomobject]@{ RequestId = 'r-1'; Refused = $null; Mode = 'inline'; Body = @{ query = 'run.last'; rowCount = 3; rows = @(@('SECRET-ROW-VALUE')) }; Trusted = $true } }
        $r = Invoke-Run -Text '{"envelopeB64":"x"}' -Invoke $inv
        @($r.Order) | Should -Be @('opensql', 'install', 'receive', 'remove:m1', 'invoke', ('token:{0}:11111111-2222-3333-4444-555555555555' -f $script:App), 'post')
        $r.Code | Should -Be 0
        ($r.Log -join "`n") | Should -Match 'request r-1 \(run\.last\): answered: 3 row\(s\) -- posted to Invardia'
        ($r.Log -join "`n") | Should -Not -Match 'SECRET-ROW-VALUE|TOKEN-VALUE-XYZ|envelopeB64'
    }
    It 'with a database session: the install view is read through the helper''s seam after its text is checked' {
        $script:RunState = $null
        $seen = New-Object System.Collections.Generic.List[string]
        $view = (@((Read-SupportQueryPack -Path $script:PackPath -Sha256 $script:PackSha)['queries']) | Where-Object { $_['name'] -eq 'install.current' })[0]
        $script:SeamRows = @{ ViewDefinition = $null; Install = @($script:GoodRow) }
        . (Join-Path $script:Root 'setup\_shared\SI-SupportReadSql.ps1')
        $script:InstallViewText = (Get-SISupportReadViews | Where-Object Name -eq 'v_support_query_install').Text
        $seam = { param($Op) if ($Op.Kind -eq 'ViewDefinition') { return , @(@{ Definition = $script:InstallViewText }) }; if ($Op.Kind -eq 'Install') { $script:InstallText = $Op.Text; return , @($script:GoodRow) }; , @() }
        $i = Read-SISupportQueryInstall -Sql $seam -Pack (Read-SupportQueryPack -Path $script:PackPath -Sha256 $script:PackSha)
        $i.Ok | Should -BeTrue; $i.Install.installId | Should -Be $script:InstId; $i.Consent | Should -Be 'troubleshoot'
        $script:InstallText | Should -Match '^SELECT TOP \(1\) \[productId\], .* FROM \[sisupportread\]\.\[v_support_query_install\];$'
        # a CHANGED view: nothing is read, every value empty
        $seam2 = { param($Op) if ($Op.Kind -eq 'ViewDefinition') { return , @(@{ Definition = 'CREATE VIEW [sisupportread].[v_support_query_install] AS SELECT 1 AS x' }) }; , @($script:GoodRow) }
        (Read-SISupportQueryInstall -Sql $seam2 -Pack (Read-SupportQueryPack -Path $script:PackPath -Sha256 $script:PackSha)).Ok | Should -BeFalse
    }
    It 'the shipped 1.0.3 keys load from SI''s vendored folder (no key-file problem, Invardia''s real support-query kid)' {
        $p = & $script:shippedPinned
        $p.KeyFileProblem | Should -BeNullOrEmpty
        $p.SupportRequestKeyId | Should -BeExactly 'https://kv-invardia-gml64wkoe7np.vault.azure.net/keys/invardia-support-query/706a3bb817ff4e999efb7822fbb00c96'
    }
    It 'with the shipped 1.0.3 keys: a request under a kid Invardia did not pin is refused keyId -- untrusted, nothing read, the refusal posted, no key-file line' {
        $script:keyMode.Shipped = $true
        $r = Invoke-Run -Text (New-Request).Text
        $r.Posted.Refused | Should -Be 'keyId'; $r.Posted.Trusted | Should -BeFalse
        ($r.Log -join "`n") | Should -Match 'refused keyId \(untrusted\)'
        ($r.Log -join "`n") | Should -Not -Match 'no support key is pinned'
    }
    It 'a helper that pins NO key (its key file missing or changed): one line says so, and the request is still refused keyId and posted' {
        $script:keyMode.Problem = 'the key file is not the one this helper version ships (SHA-256)'
        try {
            $r = Invoke-Run -Text (New-Request).Text
        } finally { $script:keyMode.Problem = $null }
        @($r.Log | Where-Object { $_ -match 'no support key is pinned' }).Count | Should -Be 1
        ($r.Log -join "`n") | Should -Match 'no support key is pinned \(the key file is not the one this helper version ships \(SHA-256\)\) -- every request is refused keyId'
        $r.Posted.Refused | Should -Be 'keyId'; $r.Posted.Trusted | Should -BeFalse
        $r.Code | Should -Be 0
    }
    It 'with the support-request key: another install''s request is refused scope (before any database call)' {
        $script:keyMode.Shipped = $false
        try {
            $other = New-Request -Env @{ installId = 'ffffffff-0000-0000-0000-00000000000f' }
            $r = Invoke-Run -Text $other.Text
            $r.Posted.Refused | Should -Be 'scope'; $r.Posted.Trusted | Should -BeFalse; $r.Posted.RequestId | Should -Be $other.Id
        } finally { $script:keyMode.Shipped = $true }
    }
    It '#1752 (framework v4/v5 Verify (j)): the SAME request base64-wrapped is refused keyId, untrusted -- the job decodes no base64 layer' {
        $script:keyMode.Shipped = $false
        try {
            $other = New-Request -Env @{ installId = 'ffffffff-0000-0000-0000-00000000000f' }
            $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($other.Text))
            ConvertFrom-SISupportQueryMessageText -Text $b64 | Should -BeExactly $b64 -Because 'the text is handed on as it is'
            $r = Invoke-Run -Text $b64
            $r.Posted.Refused | Should -Be 'keyId' -Because 'not JSON: no key id is read'
            $r.Posted.Trusted | Should -BeFalse
            # the plain request of THIS install, wrapped, is refused the same way (never answered)
            $own = New-Request
            (Invoke-Run -Text ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($own.Text)))).Posted.Refused | Should -Be 'keyId'
        } finally { $script:keyMode.Shipped = $true }
    }
    It '#1752: Invardia''s real queue message (its JSON, XML-escaped by the Storage REST call) arrives byte for byte through Receive-SIQueueMessage and verifies' {
        # Receive-SIQueueMessage itself (engine/_shared/SI-AzRest.ps1), taken by its AST; the storage call stubbed in THIS scope
        $az = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Root 'engine\_shared\SI-AzRest.ps1'), [ref]$null, [ref]$null)
        $fn = $az.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Receive-SIQueueMessage' }, $true)
        $fn | Should -Not -BeNullOrEmpty
        . ([scriptblock]::Create($fn.Extent.Text))
        $script:keyMode.Shipped = $false
        try {
            $other = New-Request -Env @{ installId = 'ffffffff-0000-0000-0000-00000000000f' }
            $o = $other.Text | ConvertFrom-Json
            # exactly as Invoke-InvardiaSupportQuery's ConvertTo-InvardiaSupportQueryMessage builds it (Invardia tools/ops, 2026-12-20)
            $text = ConvertTo-Json -Compress -InputObject ([ordered]@{ envelopeB64 = "$($o.envelopeB64)"; signature = "$($o.signature)"; keyId = "$($o.keyId)" })
            # what Get Messages answers: the stored text, XML-escaped again in the list
            $script:QueueAnswer = '<?xml version="1.0" encoding="utf-8"?><QueueMessagesList><QueueMessage><MessageId>m1</MessageId><InsertionTime>Sun, 20 Dec 2026 10:00:00 GMT</InsertionTime><ExpirationTime>Sun, 20 Dec 2026 10:15:00 GMT</ExpirationTime><PopReceipt>p1</PopReceipt><TimeNextVisible>Sun, 20 Dec 2026 10:16:00 GMT</TimeNextVisible><DequeueCount>1</DequeueCount><MessageText>' + [Security.SecurityElement]::Escape($text) + '</MessageText></QueueMessage></QueueMessagesList>'
            function Get-SIStorageUri { param($Account, $Service, $Path, $Query) "https://$Account.$Service.core.windows.net/$Path`?$Query" }
            function Invoke-SIStorageRequest { param($Method, $Uri, $Headers, $What) [pscustomobject]@{ Content = $script:QueueAnswer } }
            $m = Receive-SIQueueMessage -Account 'stsitest01' -Queue 'si-support-query' -VisibilityTimeoutSeconds 960
            $m.MessageText | Should -BeExactly $text
            ConvertFrom-SISupportQueryMessageText -Text $m.MessageText | Should -BeExactly $text
            # through the real helper: it verifies as far as the scope check (another install's id)
            (Invoke-Run -Text $m.MessageText).Posted.Refused | Should -Be 'scope'
        } finally { $script:keyMode.Shipped = $true }
    }
    It 'a failed post is said without the token, exit 1; a configuration that is wrong starts nothing' {
        $inv = { param([hashtable]$A) [pscustomobject]@{ RequestId = 'r-2'; Refused = 'error'; Mode = 'inline'; Body = @{}; Trusted = $false } }
        $a = @{ JobInput = $script:JobCfg; PackPath = $script:PackPath; PackSha256 = $script:PackSha; Receive = { [pscustomobject]@{ MessageId = 'm'; PopReceipt = 'p'; MessageText = '{}' } }
                Remove = { param($m) }; OpenSql = { $null }; ReadInstall = { param($s, $p) ConvertFrom-SISupportQueryInstallRow -Row $script:GoodRow }
                Token = { param($x, $y) 'T' }; Post = { param($o, $t) throw 'HTTP 500 Authorization: Bearer TOKEN-VALUE-XYZ' }; Invoke = $inv; Log = { param($m) $script:PostLog = $m } }
        Invoke-SISupportQueryJob @a | Should -Be 1
        $script:PostLog | Should -Match 'NOT posted'; $script:PostLog | Should -Not -Match 'TOKEN-VALUE-XYZ'
        $r = Invoke-Run -Text '{}' -JobInput ([pscustomobject]@{ Ok = $false; Why = 'SI_SQ_CLIENT_ID is not a client id' })
        $r.Code | Should -Be 1; @($r.Order).Count | Should -Be 0
    }
}
