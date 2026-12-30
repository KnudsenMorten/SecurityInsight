#Requires -Version 7.2
<#
    #1637 (framework PRIVATE-SUPPORT-READ-1 v2; v5 since 3.1.109, #1752: the message text is the request as it is) -- caj-si-support-query, WHAT ONE EXECUTION DOES. The job is started by its own
    queue si-support-query (the Invardia Support app may only put a message there); it runs as its own identity
    id-si-support-read and nothing else:
      1. opens the database as the read identity and reads ITS OWN INSTALL VALUES from the install's stored state -- the view
         sisupportread.v_support_query_install, its text checked against the signed pack's viewSha256 first: the product,
         the Invardia environment, the install id, the job name, the recorded support level and the Support app (the result's
         audience). NOTHING of these comes from the job's environment (framework point 10: a start override or a principal
         with jobs/write could set that) -- the environment only says how to REACH the database and the queue, and even that
         is untrusted (a wrong server or identity cannot pass the helper's session re-check);
      2. no Support app recorded = nothing can be answered: the request is NOT taken (it stays on the queue, expires there);
      3. takes ONE message and deletes it at once (no retry: a request is answered once or not at all);
      4. hands its body -- the signed request { envelopeB64, signature, keyId } -- to Invardia's shared helper
         (engine/_shared/vendor/support-query, byte for byte) with those install values; values that could not be read are
         empty, and the helper then refuses (scope / consent) -- nothing is read;
      5. posts the outcome to Invardia's result route with the read identity's managed-identity token for the Support app's
         audience (no key, no secret);
      6. writes ONE line per request: its id, the query, the outcome (rows / refusal code) -- never a value of a row; and one
         line when the helper pins no key (its key file missing or changed: every request refused keyId).
    Seams for the tests: -Receive / -Remove / -OpenSql / -ReadInstall / -Token / -Post / -Invoke.
#>

function Get-SISupportQueryJobConst {
    [ordered]@{
        Product    = 'si'
        Job        = 'caj-si-support-query'
        Queue      = 'si-support-query'
        BaseSchema = 'cfg'
        Reader     = 'id-si-support-read'
        InstallQuery = 'install.current'
        # a queue message is at most 64 KB; a signed request is far smaller
        MaxMessageChars = 65536
        # the hold on the taken message while it is deleted (it is deleted at once)
        VisibilitySeconds = 960
    }
}

function Read-SISupportQueryJobInput {
    <# PURE. How to REACH the database and the queue (the job's environment, written by SI's setup / updater): @{ Ok; Why;
       ClientId; Server; Database; Account }. Nothing else is read from the environment. -Env: test seam. #>
    param([hashtable]$Env)
    $e = { param($k) if ($Env) { if ($Env.ContainsKey($k)) { "$($Env[$k])".Trim() } else { '' } } else { "$([Environment]::GetEnvironmentVariable($k))".Trim() } }
    $guid = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    $no = { param($w) [pscustomobject]@{ Ok = $false; Why = $w } }
    $cid = & $e 'SI_SQ_CLIENT_ID'; if ($cid -notmatch $guid) { return (& $no 'SI_SQ_CLIENT_ID is not a client id') }
    # an Azure SQL server only (its own DNS suffix): a job told to sign in elsewhere starts nothing
    $srv = & $e 'SI_SQ_SQL_SERVER'; if ($srv -notmatch '^[a-z0-9][a-z0-9-]{0,62}\.database\.(windows\.net|usgovcloudapi\.net|chinacloudapi\.cn)$') { return (& $no 'SI_SQ_SQL_SERVER is not an Azure SQL server name (<server>.database.windows.net)') }
    $db = & $e 'SI_SQ_SQL_DATABASE'; if ($db -notmatch '^[A-Za-z0-9_.-]{1,128}$') { return (& $no 'SI_SQ_SQL_DATABASE is not a database name') }
    $acct = & $e 'SI_SQ_STORAGE_ACCOUNT'; if ($acct -notmatch '^[a-z0-9]{3,24}$') { return (& $no 'SI_SQ_STORAGE_ACCOUNT is not a storage account name') }
    [pscustomobject]@{ Ok = $true; Why = ''; ClientId = $cid.ToLowerInvariant(); Server = $srv; Database = $db; Account = $acct }
}

function ConvertTo-SISupportQueryConsent {
    <# PURE. SI's recorded support level -> the helper's consent level: none off, read metadata, troubleshoot / setup
       troubleshoot; anything else '' (not known: the helper refuses). #>
    param([AllowNull()][AllowEmptyString()][string]$Level)
    switch ("$Level".Trim().ToLowerInvariant()) { 'none' { 'off' } 'read' { 'metadata' } 'troubleshoot' { 'troubleshoot' } 'setup' { 'troubleshoot' } default { '' } }
}

function ConvertFrom-SISupportQueryInstallRow {
    <# PURE. The view's row -> @{ Ok; Why; Install (the helper's -Install); Consent; SupportAppId }. A value that is not
       there or not of its shape is EMPTY (the helper then refuses); Ok only when the product, environment, install id and
       job read right. #>
    param($Row)
    $k = Get-SISupportQueryJobConst
    $guid = '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    $get = { param($n) if ($null -eq $Row) { '' } elseif ($Row -is [System.Collections.IDictionary]) { if ($Row.Contains($n) -and $null -ne $Row[$n] -and -not ($Row[$n] -is [DBNull])) { "$($Row[$n])".Trim() } else { '' } } elseif ($Row.PSObject.Properties[$n] -and $null -ne $Row.$n) { "$($Row.$n)".Trim() } else { '' } }
    $prod = & $get 'productId'; $envId = & $get 'environmentId'; $iid = & $get 'installId'; $job = & $get 'jobName'; $app = & $get 'supportAppId'
    if ($envId -notmatch $guid) { $envId = '' }
    if ($iid -notmatch $guid) { $iid = '' }
    if ($app -notmatch $guid) { $app = '' }
    $why = @()
    if ($prod -cne $k.Product) { $why += 'the product' }
    if (-not $envId) { $why += 'the Invardia environment' }
    if (-not $iid) { $why += 'the install id' }
    if ($job -cne $k.Job) { $why += 'the job name' }
    [pscustomobject]@{
        Ok = ($why.Count -eq 0); Why = $(if ($why.Count) { 'not recorded: ' + ($why -join ', ') } else { '' })
        Install = @{ product = $k.Product; environmentId = $envId.ToLowerInvariant(); installId = $iid.ToLowerInvariant(); jobName = $k.Job; baseSchema = $k.BaseSchema; readerPrincipal = $k.Reader }
        Consent = (ConvertTo-SISupportQueryConsent (& $get 'supportLevel')); SupportAppId = $app.ToLowerInvariant()
    }
}

function Read-SISupportQueryInstall {
    <# The install values from sisupportread.v_support_query_install, AS THE READ IDENTITY (-Sql: the helper's seam), the view's
       text checked against the signed pack's viewSha256 first (a changed view = nothing read, all values empty). #>
    param([Parameter(Mandatory)][scriptblock]$Sql, [Parameter(Mandatory)][System.Collections.IDictionary]$Pack)
    $k = Get-SISupportQueryJobConst
    $q = Get-SupportQueryPackQuery -Pack $Pack -Name $k.InstallQuery
    if (-not $q) { return (ConvertFrom-SISupportQueryInstallRow -Row $null) }
    if (Test-SupportQueryJobView -Sql $Sql -Query $q -Product $k.Product) { return (ConvertFrom-SISupportQueryInstallRow -Row $null) }
    $rows = Invoke-SupportQueryRows -Sql $Sql -Kind 'Install' -Text ('SELECT TOP (1) {0} FROM [sisupportread].[{1}];' -f ((@($q['columns']) | ForEach-Object { "[$_]" }) -join ', '), [string]$q['view']) -Parameters @()
    ConvertFrom-SISupportQueryInstallRow -Row @($rows)[0]
}

function ConvertFrom-SISupportQueryMessageText {
    <# PURE. A queue message's text -> the request text the helper reads, AS IT IS (framework PRIVATE-SUPPORT-READ-1 v4/v5
       point 1, the wire format: the MessageText IS the JSON { envelopeB64, signature, keyId }; the Storage REST API's XML
       escaping is already undone by Receive-SIQueueMessage's XML parse). #1752: NO base64 layer is decoded -- a base64-wrapped
       body reaches the helper unchanged and is refused keyId (not JSON: no key id is read). Cut to the queue's 64 KB. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $t = "$Text".Trim()
    $max = (Get-SISupportQueryJobConst).MaxMessageChars
    if ($t.Length -gt $max) { $t = $t.Substring(0, $max) }
    $t
}

function Get-SISupportQueryOutcomeLine {
    <# PURE. The one line per request: its id, the query, the outcome -- never a value of a row. #>
    param([Parameter(Mandatory)]$Outcome, [string]$Posted = '')
    $id = if ($Outcome.RequestId) { [string]$Outcome.RequestId } else { '(no readable id)' }
    $q = ''; try { if ($Outcome.Body -and $Outcome.Body.Contains('query')) { $q = [string]$Outcome.Body['query'] } } catch { $q = '' }
    $what = if ($Outcome.Refused) { 'refused {0} ({1})' -f $Outcome.Refused, $(if ($Outcome.Trusted) { 'trusted' } else { 'untrusted' }) }
            elseif ($Outcome.Mode -eq 'export') { 'export: {0} chunk(s)' -f [int]$Outcome.Chunks }
            else { $n = 0; try { $n = [int]$Outcome.Body['rowCount'] } catch { $n = 0 }; 'answered: {0} row(s){1}' -f $n, $(if ($Outcome.Body -and $Outcome.Body['truncated']) { ', truncated' } else { '' }) }
    ('request {0}{1}: {2}{3}' -f $id, $(if ($q) { ' (' + $q + ')' } else { '' }), $what, $(if ($Posted) { ' -- ' + $Posted } else { '' }))
}

function Invoke-SISupportQueryJob {
    <#
        ONE EXECUTION (see the header). Returns the exit code: 0 = no message, nothing answerable (no Support app: nothing
        taken), or one request handled and its outcome posted; 1 = the configuration or our list of questions is wrong, or the outcome could not be
        posted. Never logs a row value, a token or the request.
          -OpenSql { } -> an OPEN SqlConnection as the read identity ($null = could not)
          -ReadInstall { param($Seam, $Pack) } -> ConvertFrom-SISupportQueryInstallRow's answer (default Read-SISupportQueryInstall)
          -Receive { } -> @{ MessageId; PopReceipt; MessageText } or $null     -Remove { param($Message) }
          -Token { param($Audience, $ClientId) } -> token                     -Post { param($Outcome, $Token) }
          -Invoke { param([hashtable]$A) } -> the outcome                     -PackPath / -PackSha256 (the build-time literal)
    #>
    param([Parameter(Mandatory)]$JobInput, [Parameter(Mandatory)][scriptblock]$Receive, [Parameter(Mandatory)][scriptblock]$Remove,
          [Parameter(Mandatory)][scriptblock]$OpenSql, [Parameter(Mandatory)][scriptblock]$Token, [Parameter(Mandatory)][scriptblock]$Post,
          [Parameter(Mandatory)][string]$PackPath, [Parameter(Mandatory)][string]$PackSha256,
          [scriptblock]$ReadInstall = { param($Seam, $Pack) Read-SISupportQueryInstall -Sql $Seam -Pack $Pack },
          [scriptblock]$Invoke = { param([hashtable]$A) Invoke-SupportQueryRequest @A },
          [scriptblock]$Log = { param($m) [Console]::Out.WriteLine('[supportquery] ' + $m); [Console]::Out.Flush() })
    if (-not $JobInput.Ok) { & $Log ('not started: ' + $JobInput.Why); return 1 }
    # the helper pins NO key when its key file is missing or not Invardia's (helper 1.0.1 and later): every request is then refused keyId.
    # Said once per execution, in the helper's own fixed words; the flow goes on (the refusal is still posted to Invardia).
    $keyProblem = $null
    try { $keyProblem = [string](Get-SupportQueryPinnedKey).KeyFileProblem } catch { $keyProblem = 'the pinned keys could not be read' }
    if ($keyProblem) { & $Log ('no support key is pinned (' + $keyProblem + ') -- every request is refused keyId until the vendored support-query helper is Invardia''s, byte for byte') }
    $conn = $null; $seam = $null; $outcome = $null
    try {
        # 1. the database as the read identity, and the install's OWN values from it
        $openFailed = $false
        try { $conn = & $OpenSql } catch { $conn = $null; $openFailed = $true; & $Log ('the database could not be opened as the read identity: ' + ($_.Exception.GetType().Name)) }
        $seam = if ($conn) { New-SupportQuerySqlSession -Connection $conn } else { { param($Op) throw 'support-query: no database session' } }
        # without our own list of questions nothing can be read or answered, and that is the reason to name -- not the install's values
        $pack = $null
        try { $pack = Read-SupportQueryPack -Path $PackPath -Sha256 $PackSha256 }
        catch { & $Log ('our list of questions (the query pack) is missing, or is not the one this version was built with -- no request is taken, nothing is read (' + ($_.Exception.Message -replace '\s+', ' ') + ')'); return 1 }
        $inst = $null
        # (without a session the seam throws: the view cannot be read, every value stays empty and a request is refused)
        try { $inst = & $ReadInstall $seam $pack } catch { $inst = $null }
        if (-not $inst) { $inst = ConvertFrom-SISupportQueryInstallRow -Row $null }
        # #1775 (framework SUPPORT-ACCESS-1): at support level None the read identity's database user is REMOVED by design (no
        # Invardia access) -- its sign-in is refused and nothing can be read. That is "not used", never a failure or an alert:
        # exit 0, no request taken (it stays on the queue and expires; Invardia sends none at None)
        if ($openFailed -and -not $inst.SupportAppId) { & $Log 'not used: support level is None or the support read has no database access yet -- at support level None its database user is removed by design (no Invardia access); no request is taken'; return 0 }
        if (-not $inst.Ok) { & $Log ('the install''s own values could not be read ({0}) -- a request is refused, nothing is read' -f $(if ($inst.Why) { $inst.Why } else { 'no database session' })) }
        # 2. no Support app recorded: nothing could be answered -- the request is NOT taken (it stays on the queue and expires)
        if (-not $inst.SupportAppId) { & $Log 'no Invardia Support app is recorded at this install -- no request is taken (nothing could be answered)'; return 0 }
        # 3. ONE message, deleted at once
        $msg = $null
        try { $msg = & $Receive } catch { & $Log ('the queue could not be read: ' + ($_.Exception.Message -replace '\s+', ' ')); return 1 }
        if (-not $msg) { & $Log 'no request on the queue -- nothing to do'; return 0 }
        try { & $Remove $msg } catch { & $Log ('the request could not be taken off the queue (' + ($_.Exception.Message -replace '\s+', ' ') + ') -- it is answered once anyway: its nonce is one-time') }
        $text = ConvertFrom-SISupportQueryMessageText -Text ([string]$msg.MessageText)
        # THE ONE METADATA READ OUTSIDE THE JOURNAL: is a data-writing pipeline run going (the export gate's 'busy') -- read
        # through the run_last view as the read identity, before the helper; not known = $null = an export is refused busy
        $dataWrite = $null
        if ($conn) {
            try {
                $cmd = $conn.CreateCommand(); $cmd.CommandTimeout = 30   # limit-ok: one COUNT over the run_last view before a support export; not answered in 30 s = not known = the export is refused busy, nothing is cut
                $cmd.CommandText = "SELECT COUNT_BIG(*) FROM [sisupportread].[run_last] WHERE runState IN (N'Starting', N'Running');"
                $dataWrite = ([long]$cmd.ExecuteScalar() -gt 0)
            } catch { $dataWrite = $null }
        }
        # 4. the helper, with the install's own values only
        $a = @{ Request = $text; Install = $inst.Install; PackPath = $PackPath; PackSha256 = $PackSha256
                ConsentLevel = [string]$inst.Consent; Sql = $seam; DataWriteInProgress = $dataWrite; ExportInProgress = $false; InBusinessHours = $null }
        $outcome = & $Invoke $a
    } finally {
        if ($conn) { try { $conn.Dispose() } catch { } }
    }
    if (-not $outcome) { & $Log 'the request gave no outcome -- nothing posted'; return 1 }
    # 5. the outcome posted with the read identity's token for the recorded Support app's audience
    try {
        $tok = & $Token $inst.SupportAppId $JobInput.ClientId
        $null = & $Post $outcome $tok
        & $Log (Get-SISupportQueryOutcomeLine -Outcome $outcome -Posted 'posted to Invardia')
        return 0
    } catch {
        & $Log (Get-SISupportQueryOutcomeLine -Outcome $outcome -Posted ('NOT posted (' + ($_.Exception.Message -replace '\s+', ' ' -replace 'Bearer\s+\S+', 'Bearer ***') + ')'))
        return 1
    }
}
