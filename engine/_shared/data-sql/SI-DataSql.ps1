#Requires -Version 5.1
<#
    SecurityInsight Pro -- the data sync's SQL side (REQUIREMENTS §9.3.3 phase B): the connection, the set-based
    writes, the daily aggregates and the retention purge, against sql/si-data-schema.sql (schema `sidata`).

    ONE SEAM. Every statement goes through -Invoke: a scriptblock (sql, params-hashtable, mode 'reader'|'nonquery'|
    'scalar') -- the vulnerability target's seam (engine/close-loop/_shared/SI-VulnTarget.ps1), so the tests replace
    the database with a fake that records calls. The default opens a connection per call with an Entra token: the
    container job's MANAGED IDENTITY when $global:SI_UseManagedIdentity, else the engine SPN's CERTIFICATE. No SQL
    login, no secret. ONE token per ~45 minutes.

    SET-BASED. Rows travel as ONE JSON parameter per chunk and land in one statement (OPENJSON), each chunk in its own
    transaction. A collection is visible only once its LAST chunk landed and it is marked 'Complete'.

    RETENTION is here, not in the schema file (that one is additive only). It purges sidata collections older than the
    retention, in batches sized from their measured time; vuln.*, si.* and cfg.* are never touched.

    PS 5.1 safe.
#>

# #1332 the readers' finding source (the reader jobs' seam: their reads of the findings go to the served views)
if (-not (Get-Command -Name 'New-SIFindingSourceInvoke' -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-FindingSource.ps1') }
if (-not (Get-Command -Name 'Get-SIDataFullTextSql' -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-FullListSql.ps1') }

# The certificate lookup and the SPN token are the identity ledger's (same SPN, same host). Loaded, not copied.
if (-not (Get-Command -Name 'Get-SILedgerAccessToken' -ErrorAction SilentlyContinue)) {
    $__ledger = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'data-model\identity\SI-ObjectLedgerStore.ps1'
    if (Test-Path -LiteralPath $__ledger) { . $__ledger }
}

# #1336 the bulk load of the large writers (Write-SIDataLoadRows) -- loaded with the seam it uses
if (-not (Get-Command -Name 'Write-SIDataLoadRows' -ErrorAction SilentlyContinue)) {
    $__bulk = Join-Path $PSScriptRoot 'SI-DataBulkLoad.ps1'
    if (Test-Path -LiteralPath $__bulk) { . $__bulk }
}

# #1670 what the seam's closure takes as VALUES, loaded at this file's own scope (a load inside New-SIDataSqlInvoke lived only
# in that function's scope: the beat's own calls by name found nothing once it had returned, and no beat was ever made in a
# job) -- the named wait beat (#1310), the step progress mark's SQL, and the SQL pacing's distress note (a job that loads only
# this file noted no statement timeout)
if (-not (Get-Command -Name 'Start-SIWaitBeat' -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent $PSScriptRoot) 'SI-WaitBeat.ps1') }
if (-not (Get-Command -Name 'Get-SIStepProgressMarkSql' -ErrorAction SilentlyContinue)) { $__sisp = Join-Path (Split-Path -Parent $PSScriptRoot) 'SI-StepPhase.ps1'; if (Test-Path -LiteralPath $__sisp) { . $__sisp } }
if (-not (Get-Command -Name 'Write-SISqlPacingDistress' -ErrorAction SilentlyContinue)) { $__sipc = Join-Path $PSScriptRoot 'SI-SqlPacing.ps1'; if (Test-Path -LiteralPath $__sipc) { . $__sipc } }

function Get-SIDataSqlBeatMarkTarget {
    <#
        #1670 (b): where a long call's wait beat moves this execution's progress mark (cfg.StepProgress, on the SETTINGS
        database) -- for EVERY real seam, whichever database it opens (the data sync's data database included). The
        connection string of the settings database (-SettingsServer / -SettingsDatabase, default the run's
        SI_ProSqlServer / SI_ProSqlDatabase), or '' when there is none, its host is not Azure SQL, its name is not a name, or
        the seam is a test's own connection (-TestConnection). PURE over its inputs. Never throws.
    #>
    param([string]$SettingsServer = [string]$global:SI_ProSqlServer, [string]$SettingsDatabase = [string]$global:SI_ProSqlDatabase, [switch]$TestConnection)
    try {
        if ($TestConnection -or -not "$SettingsServer".Trim() -or -not "$SettingsDatabase".Trim()) { return '' }
        if (-not (Get-Command -Name New-SISqlConnectionString -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'SI-OutboundTrust.ps1')) }
        if (Test-SIAzureSqlHost -Server $SettingsServer) { return '' }
        if (Test-SISqlDatabaseName -Database $SettingsDatabase) { return '' }
        [string](New-SISqlConnectionString -Server $SettingsServer -Database $SettingsDatabase)
    } catch { '' }
}

function New-SIDataSqlInvoke {
    <# The default -Invoke: a connection per call, Entra token (managed identity in a container, else certificate). #>
    param(
        [Parameter(Mandatory)][string]$Server,
        [Parameter(Mandatory)][string]$Database,
        [string]$AppId,
        [string]$TenantId,
        [string]$CertThumbprint,
        # 0 = no limit (owner 2026-10-22: "i accept no limits"): deletes and aggregates touch many rows; long work is batched and says its progress
        [int]$CommandTimeoutSec = 0,
        # test seams: -TokenSeam { } -> a token (no sign-in); -Connect { param($Server, $Database, $Token) } -> an open
        # connection; -Sleep { param($Seconds) }; -StatementWaits = the pauses of the statement retry (Get-SISqlStatementRetryWaits)
        [scriptblock]$TokenSeam, [scriptblock]$Connect, [scriptblock]$Sleep, [int[]]$StatementWaits
    )
    $srv = $Server; $db = $Database; $app = $AppId; $ten = $TenantId; $timeout = $CommandTimeoutSec
    # the engine's Azure SQL access token goes ONLY to an Azure SQL server (a test's own token seam is never a real token)
    if (-not (Get-Command -Name New-SISqlConnectionString -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine((Split-Path -Parent $PSScriptRoot), 'SI-OutboundTrust.ps1')) }
    if (-not $TokenSeam) {
        $hostWhy = Test-SIAzureSqlHost -Server $Server
        if ($hostWhy) { throw ("New-SIDataSqlInvoke: the database is not opened -- {0}" -f $hostWhy) }
    }
    # the database is a NAME, and the connection string is BUILT: a ';' in a setting never adds a keyword (another server)
    $dbWhy = Test-SISqlDatabaseName -Database $Database
    if ($dbWhy) { throw ("New-SIDataSqlInvoke: the database is not opened -- {0}" -f $dbWhy) }
    $csText = New-SISqlConnectionString -Server $Server -Database $Database
    # A GetNewClosure() block cannot see functions the caller dot-sourced, so the token function travels INTO the
    # closure as a value (as in SI-VulnTarget.ps1).
    if ($TokenSeam) {
        $getToken = $TokenSeam
    } elseif ($global:SI_UseManagedIdentity) {
        if (-not (Get-Command -Name 'Get-SIManagedIdentityToken' -ErrorAction SilentlyContinue)) {
            throw 'New-SIDataSqlInvoke: managed identity is on but the identity token helper is not loaded -- this sign-in works only inside a SecurityInsight container.'
        }
        $miFn = ${function:Get-SIManagedIdentityToken}
        $getToken = { & $miFn -Resource 'https://database.windows.net/' }.GetNewClosure()
    } else {
        if (-not (Get-Command -Name 'Get-SILedgerAccessToken' -ErrorAction SilentlyContinue)) {
            throw 'New-SIDataSqlInvoke: the SQL token helper (data-model\identity\SI-ObjectLedgerStore.ps1) is not installed.'
        }
        if (-not $AppId -or -not $TenantId -or -not $CertThumbprint) {
            throw 'New-SIDataSqlInvoke: the engine identity (SI_SPN_AppId / SI_SPN_TenantId / SI_SPN_CertThumbprint) is not set.'
        }
        $cert = Get-SILedgerCertificate -Thumbprint $CertThumbprint
        if (-not $cert) { throw ("New-SIDataSqlInvoke: certificate {0} with a private key was not found in LocalMachine or CurrentUser." -f $CertThumbprint) }
        $tokenFn = ${function:Get-SILedgerAccessToken}
        $getToken = { & $tokenFn -Certificate $cert -AppId $app -TenantId $ten }.GetNewClosure()
    }
    $tokenCache = @{ Token = $null; Until = [datetime]::MinValue }
    # the shared open-with-retry, as a value (the closure below cannot see dot-sourced functions)
    if (-not (Get-Command -Name 'Open-SISqlConnectionRetry' -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent $PSScriptRoot) 'SI-SqlRetry.ps1') }
    $openSql = ${function:Open-SISqlConnectionRetry}
    # the statement retry (SI-SqlRetry.ps1), as values: which failures are Azure SQL's platform answers, and the pauses
    $isTransient = ${function:Test-SISqlStatementTransient}
    # 2026-12-01 (3.1.66) a statement that timed out or was throttled is noted for the SQL pacing (SI-SqlPacing.ps1): it backs
    # off then, whether people use the web app or not (as a value: the closure cannot see dot-sourced functions)
    $distressFn = ${function:Write-SISqlPacingDistress}
    $waits =if ($PSBoundParameters.ContainsKey('StatementWaits')) { @($StatementWaits) } else { @(Get-SISqlStatementRetryWaits) }
    $sleepFn = if ($Sleep) { $Sleep } else { { param($s) Start-Sleep -Seconds $s } }
    $connectFn = $Connect
    # #1310 (framework 8.18): one call that runs long says what it waits on (SI-WaitBeat.ps1), as values for the closure.
    # #1670: EVERYTHING the beat needs is resolved HERE, as values -- the compiled beat type and the mark's SQL -- so the beat
    # never looks a function up by name when the call runs (it found none in a job: SI-WaitBeat.ps1 was loaded in this
    # function's scope only, and no [wait] line was ever written). The mark goes to the SETTINGS database (cfg.StepProgress)
    # for every real seam, the data database's included (Get-SIDataSqlBeatMarkTarget); a test's own -Connect has none.
    if (-not (Get-Command -Name 'Start-SIWaitBeat' -ErrorAction SilentlyContinue)) { . (Join-Path (Split-Path -Parent $PSScriptRoot) 'SI-WaitBeat.ps1') }
    $beatStart = ${function:Start-SIWaitBeat}; $beatStop = ${function:Stop-SIWaitBeat}; $beatWhat = ${function:Get-SIWaitBeatWhat}
    $beatType = $null; try { $beatType = Get-SIWaitBeatType } catch { $beatType = $null }
    $beatMarkSql = ''; if (Get-Command -Name 'Get-SIStepProgressMarkSql' -ErrorAction SilentlyContinue) { $beatMarkSql = [string](Get-SIStepProgressMarkSql) }
    $beatMarkCs = Get-SIDataSqlBeatMarkTarget -TestConnection:([bool]$Connect)
    # a call can run longer than its token lives (a day): the mark renews it at the job's own identity endpoint
    $beatRenew = $null; if (-not $TokenSeam) { try { $beatRenew = Get-SIWaitBeatRenewal } catch { $beatRenew = $null } }
    # #738: what a reader on ANOTHER thread needs to make the same connection (Risk Analysis reads its next page while it
    # posts the current one): the connection string and a current token -- values, never this script block
    $connInfo = {
        if (-not $tokenCache.Token -or [datetime]::UtcNow -ge $tokenCache.Until) {
            $tokenCache.Token = & $getToken
            $tokenCache.Until = [datetime]::UtcNow.AddMinutes(45)
        }
        @{ ConnectionString = $csText; AccessToken = $tokenCache.Token; CommandTimeout = $timeout }
    }.GetNewClosure()
    $invoke = {
        # mode 'stream' (#639): each row is handed to -OnRow ({ param($Row) }, a hashtable) as it is read, never collected;
        # the answer is the number of rows. 'reader' / 'rows' collect every row -- for a read that is bounded by its query.
        param([string]$sql, $p, [string]$mode, [scriptblock]$OnRow)
        # #1518 a caller with a TIME BUDGET (the duplicate check) names this call's command time limit in -p SICommandTimeoutSec
        # (never sent as a parameter); a call that runs past it is not run again -- the caller's budget is spent
        $callTimeout = $timeout
        if ($p -is [System.Collections.IDictionary] -and $p.Contains('SICommandTimeoutSec')) {
            $callTimeout = [int]$p['SICommandTimeoutSec']; $q = @{}; foreach ($k in @($p.Keys)) { if ($k -ne 'SICommandTimeoutSec') { $q[$k] = $p[$k] } }; $p = $q
        }
        # #1670 (c) a call that is no wait (a session that only HOLDS a lock while other calls of the seam do the work, each with
        # its own beat) says so in -p SIWaitBeat = 'off' (never sent as a parameter): no beat of its own
        $beatOff = $false
        if ($p -is [System.Collections.IDictionary] -and $p.Contains('SIWaitBeat')) {
            $beatOff = ([string]$p['SIWaitBeat'] -eq 'off'); $q = @{}; foreach ($k in @($p.Keys)) { if ($k -ne 'SIWaitBeat') { $q[$k] = $p[$k] } }; $p = $q
        }
        # THE OPEN is retried (the shared Open-SISqlConnectionRetry, SI-SqlRetry.ps1): a failover, a serverless resume, a busy
        # database or a client timeout -- with a fresh token each time (the sweep of 2026-10-22: one 40613 here failed the
        # whole step). The STATEMENT has its own retry, below.
        $tok = {
            param([bool]$Fresh)
            if ($Fresh -or -not $tokenCache.Token -or [datetime]::UtcNow -ge $tokenCache.Until) {
                $tokenCache.Token = & $getToken
                $tokenCache.Until = [datetime]::UtcNow.AddMinutes(45)
            }
            $tokenCache.Token
        }
        # A STATEMENT that meets one of Azure SQL's platform answers (Test-SISqlStatementTransient: the log not available, a
        # rollback during recovery, a failover, busy, a reset connection, "a severe error occurred") is run again on a NEW
        # connection after a pause (Get-SISqlStatementRetryWaits: 6 more attempts over about 9 minutes, owner 2026-10-29), and
        # the log says so. Live 2026-10-28: one 9001 here ended a 52-hour data sync. Most of those answers roll the statement
        # back, but 4083 and a reset connection may hide a COMMIT, so a statement sent here must be safe to run twice (a
        # 'SET x = x + n' is not, unless it skips by a mark written in its own transaction -- the scoped asset-count deltas,
        # Get-SIDataScopedStepDoneSql; SIv3-ReplaySafeSql.Tests.ps1 checks every statement); every writer of the data sync is checked by its own count
        # (a collection is complete only when its rows equal the source's; the findings per CI and the key figures are
        # replaced in one checked transaction). NEVER redone: a stream that has handed a row on (it would hand it on twice),
        # an open that failed (Open-SISqlConnectionRetry retried it already), and every other error (a query defect fails on
        # attempt 1). Past the last attempt the error is thrown tagged transient-sql (Exception.Data['SIErrorClass']).
        $state = @{ Delivered = 0L; OpenFailed = $false }
        $attemptOnce = {
            $cn = $null
            try { $cn = $(if ($connectFn) { & $openSql -Server $srv -Database $db -Token $tok -Connect $connectFn } else { & $openSql -Server $srv -Database $db -Token $tok }) }
            catch { $state.OpenFailed = $true; try { $_.Exception.Data['SIOpenFailed'] = $true } catch { }; throw }   # (marked: nothing was sent)
            try {
                # mode 'session' (no fixed limits, owner 2026-10-22): ONE connection for several plain batches, so #temp tables
                # live from one step to the next and each step is its own command -- the caller says its progress between them.
                # -OnRow { param($Run) } gets $Run = { param($Sql, $Mode) } ('scalar' | 'reader' | 'beside' | anything else = no answer);
                # a batch is sent WITHOUT parameters (a parameterised command runs in sp_executesql, which drops its #temp tables)
                if ($mode -eq 'session') {
                    if (-not $OnRow) { throw "SQL mode 'session' needs a step callback (OnRow)." }
                    $sessionCn = $cn; $sessionTimeout = $timeout
                    $run = {
                        param([string]$StepSql, [string]$StepMode)
                        $sc = $sessionCn.CreateCommand(); $sc.CommandText = $StepSql; $sc.CommandTimeout = $sessionTimeout
                        switch ($StepMode) {
                            'scalar' { $v = $sc.ExecuteScalar(); if ($v -is [System.DBNull]) { $null } else { $v } }
                            'reader' {
                                $rd = $sc.ExecuteReader(); $out = New-Object System.Collections.Generic.List[object]
                                try { while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $(if ($rd.IsDBNull($i)) { $null } else { $rd.GetValue($i) }) }; $out.Add($h) } } finally { $rd.Close() }
                                , $out.ToArray()
                            }
                            # beside: started and not waited for, while the callback does its work; the callback ends it (Command.Cancel())
                            'beside' { $sc.CommandTimeout = 0; @{ Command = $sc; Task = $sc.ExecuteNonQueryAsync() } }
                            default { [void]$sc.ExecuteNonQuery() }
                        }
                    }.GetNewClosure()
                    return (& $OnRow $run)
                }
                $cmd = $cn.CreateCommand(); $cmd.CommandText = $sql; $cmd.CommandTimeout = $callTimeout
                if ($p) { foreach ($k in $p.Keys) { [void]$cmd.Parameters.AddWithValue('@' + $k, $(if ($null -eq $p[$k]) { [System.DBNull]::Value } else { $p[$k] })) } }
                switch ($mode) {
                    # 'rows' is the same read as 'reader': the callers of the v3 model (which CIs the collection scope leaves out, the
                    # finding lifecycle's counts, the finding model's counts) ask for 'rows' -- unanswered, their statements ran
                    # but nothing came back, so an out-of-scope CI's findings closed as fixed instead of freezing
                    { $_ -in 'reader', 'rows' } {
                        $rd = $cmd.ExecuteReader()
                        $out = New-Object System.Collections.Generic.List[object]
                        while ($rd.Read()) { $h = @{}; for ($i = 0; $i -lt $rd.FieldCount; $i++) { $h[$rd.GetName($i)] = $rd.GetValue($i) }; $out.Add($h) }
                        $rd.Close(); , $out.ToArray()
                    }
                    'stream' {
                        if (-not $OnRow) { throw "SQL read mode 'stream' needs a row callback (OnRow)." }
                        $rd = $cmd.ExecuteReader()
                        $n = 0L
                        try {
                            $names = [string[]]::new($rd.FieldCount)
                            for ($i = 0; $i -lt $rd.FieldCount; $i++) { $names[$i] = $rd.GetName($i) }
                            while ($rd.Read()) {
                                $h = @{}; for ($i = 0; $i -lt $names.Length; $i++) { $h[$names[$i]] = $rd.GetValue($i) }
                                $state.Delivered++; $null = & $OnRow $h
                                $n++
                            }
                        } finally { $rd.Close() }
                        $n
                    }
                    'scalar' { $cmd.ExecuteScalar() }
                    default  { [void]$cmd.ExecuteNonQuery() }
                }
            } catch {
                # 2026-12-01 (3.1.66) a timeout or the database's throttling: the pacing backs off (never fails the statement's own path)
                # (3.1.82 #1563, review round 1) EXCEPT the caller's OWN call limit (-p SICommandTimeoutSec: the issue rows' measured
                # limit, a retention batch's, the duplicate check's budget) -- the engine stopped its own statement, the database
                # did not answer slowly: never a reason for the pacing to slow everything after it
                $ownLimit = ($callTimeout -ne $timeout -and [string]$_.Exception.Message -match '(?i)timeout expired|timeout period elapsed')
                if ($distressFn -and -not $ownLimit) { try { $null = & $distressFn -ErrorRecord $_ } catch { } }
                # a broken connection is not handed out again by the pool
                if ($cn -is [System.Data.SqlClient.SqlConnection]) { try { [System.Data.SqlClient.SqlConnection]::ClearPool($cn) } catch { } }
                throw
            } finally { if ($cn) { $cn.Dispose() } }
        }
        $try = 0
        # #1310: the named wait beat of THIS call -- made now, ended in the finally below (it never outlives the call)
        $__wb = $null
        if (-not $beatOff -and $null -ne $beatType) {
            try {
                $__wbArgs = @{ What = (& $beatWhat -Database $db -Mode $mode -Sql $sql); BeatType = $beatType; MarkSql = $beatMarkSql }
                if ($global:SI_WaitBeatEveryMs -is [int] -and [int]$global:SI_WaitBeatEveryMs -gt 0) { $__wbArgs['FirstMs'] = [int]$global:SI_WaitBeatEveryMs; $__wbArgs['EveryMs'] = [int]$global:SI_WaitBeatEveryMs }   # tests only
                # the mark: the settings database, with this seam's token (taken now, so the first call of a seam marks too)
                if ($beatMarkCs) { $__mt = ''; try { $__mt = [string](& $tok $false) } catch { $__mt = '' }; if ($__mt) { $__wbArgs['ConnectionString'] = $beatMarkCs; $__wbArgs['AccessToken'] = $__mt; if ($beatRenew) { $__wbArgs['RenewUri'] = $beatRenew.Uri; $__wbArgs['RenewHeader'] = $beatRenew.Header } } }
                $__wb = & $beatStart @__wbArgs
            } catch { $__wb = $null }
        }
        try {
        while ($true) {
            try { & $attemptOnce; break }
            catch {
                $err = $_
                $transient = [bool](& $isTransient $err)
                if (-not $transient -or $state.OpenFailed) { throw }
                if ($callTimeout -ne $timeout -and ([string]$err.Exception.Message -match '(?i)timeout expired|timeout period elapsed')) { throw }
                $first = (([string]$err.Exception.Message) -split "`n")[0].Trim()
                if ($state.Delivered -gt 0 -or $try -ge @($waits).Count) {
                    $why = if ($state.Delivered -gt 0) { '{0:N0} row(s) were already read, so the read is not repeated' -f $state.Delivered } else { 'it was tried {0} time(s)' -f ($try + 1) }
                    $ex = New-Object System.Exception(('the database {0} answered a temporary Azure SQL error ({1}); {2} -- transient-sql' -f $db, $first, $why), $err.Exception)
                    $ex.Data['SIErrorClass'] = 'transient-sql'
                    throw $ex
                }
                $w = [int]@($waits)[$try]; $try++
                Write-Host ('       the database {0} answered a temporary Azure SQL error ({1}) -- connecting again and running the statement again in {2} s ({3}/{4})' -f $db, $first, $w, $try, @($waits).Count) -ForegroundColor DarkYellow
                if ($w -gt 0) { & $sleepFn $w }
                # a statement that must know that it was sent before (its first answer may be lost while it was stored) carries this mark
                $sql = $sql.Replace('0 /*sent before*/', '1 /*sent before*/')
            }
        }
        } finally { if ($null -ne $__wb) { $global:SI_WaitBeatLast = & $beatStop $__wb } }
    }.GetNewClosure()
    $invoke | Add-Member -NotePropertyName SIConnectionInfo -NotePropertyValue $connInfo
    # #1336 the bulk load (SI-DataBulkLoad.ps1): an OPEN connection of this seam (the same open-with-retry and token), for
    # SqlBulkCopy and its batch transaction; the caller disposes it
    $bulkOpen = {
        $tk = {
            param([bool]$Fresh)
            if ($Fresh -or -not $tokenCache.Token -or [datetime]::UtcNow -ge $tokenCache.Until) { $tokenCache.Token = & $getToken; $tokenCache.Until = [datetime]::UtcNow.AddMinutes(45) }
            $tokenCache.Token
        }
        if ($connectFn) { & $openSql -Server $srv -Database $db -Token $tk -Connect $connectFn } else { & $openSql -Server $srv -Database $db -Token $tk }
    }.GetNewClosure()
    $invoke | Add-Member -NotePropertyName SIBulkOpen -NotePropertyValue $bulkOpen
    # the database this seam writes to: the write pacing (SI-SqlPacing.ps1) reads ITS load -- only a seam marked so is read
    $invoke | Add-Member -NotePropertyName SISqlTarget -NotePropertyValue ([pscustomobject]@{ Server = $srv; Database = $db })
    # this seam reads row by row (mode 'stream', Invoke-SIDataSqlStream)
    $invoke | Add-Member -NotePropertyName SISqlStream -NotePropertyValue $true
    # this seam runs several batches on one connection (mode 'session': the key figures in steps, with progress)
    $invoke | Add-Member -NotePropertyName SISqlSession -NotePropertyValue $true
    # 2026-10-29 this seam runs the data sync's heavy steps in key ranges, each range one command (SI-DataCi.ps1 "KEY RANGES")
    $invoke | Add-Member -NotePropertyName SISqlRanged -NotePropertyValue $true
    $invoke
}

function Invoke-SIDataSqlStream {
    <#
        #639: a SQL read of ANY size, a row (or a page) at a time -- never every row collected. -OnRow { param($Row) } gets
        each row (a hashtable: column -> value) as it is read; -OnPage { param($Rows) } gets them in pages of -PageRows
        (both may be given). Returns the number of rows read.
        A seam that reads row by row (New-SIDataSqlInvoke, marked SISqlStream) is asked in mode 'stream'; any other seam (a
        test's fake) is asked in mode 'reader' and its rows are handed on the same way -- the same callbacks either way.
        The 'reader' mode stays for reads bounded by their query (a count, a TOP, one key).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, $Params, [scriptblock]$OnRow,
          [scriptblock]$OnPage, [int]$PageRows = 5000)
    if (-not $OnRow -and -not $OnPage) { throw 'Invoke-SIDataSqlStream: give -OnRow or -OnPage.' }
    if ($PageRows -lt 1) { $PageRows = 1 }
    $state = @{ Page = (New-Object System.Collections.Generic.List[object]) }
    $__on = $OnRow; $__pg = $OnPage; $__n = $PageRows
    $each = {
        param($Row)
        if ($__on) { $null = & $__on $Row }
        if ($__pg) {
            $state.Page.Add($Row)
            if ($state.Page.Count -ge $__n) { $pg = $state.Page.ToArray(); $state.Page.Clear(); $null = & $__pg $pg }
        }
    }.GetNewClosure()
    $n = 0L
    $streams = [bool]($Invoke.PSObject.Properties['SISqlStream'] -and $Invoke.SISqlStream)
    if ($streams) {
        $n = [long](& $Invoke $Sql $Params 'stream' $each)
    } else {
        # (a seam answers its rows as ONE array: , $rows -- assigned, then walked)
        $got = & $Invoke $Sql $Params 'reader'
        foreach ($r in @($got)) { if ($null -eq $r) { continue }; & $each $r; $n++ }
        $got = $null
    }
    if ($__pg -and $state.Page.Count -gt 0) { $pg = $state.Page.ToArray(); $state.Page.Clear(); $null = & $__pg $pg }
    $n
}

# ------------------------------------------------------------------------------------------------------------------
#  THE STATEMENTS -- pure text, so their shape is testable
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataSchemaCheckSql {
    "SELECT CASE WHEN OBJECT_ID('sidata.Collection') IS NOT NULL AND OBJECT_ID('sidata.Finding') IS NOT NULL AND OBJECT_ID('sidata.FindingDaily') IS NOT NULL AND OBJECT_ID('sidata.VulnLifecycleDaily') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataLoadedSql {
    # #638: with who wrote it (Source 'risk-analysis' = Risk Analysis wrote it itself -- never loaded from Log Analytics again)
    # #717: and whether the retention removed its rows (Retired = 1) -- such a collection is never loaded again either
    @"
IF COL_LENGTH('sidata.Collection', 'Source') IS NULL
    SELECT CollectionId, CollectionTime, Status, CAST(NULL AS nvarchar(16)) AS Source FROM sidata.Collection WHERE Kind = @Kind AND CollectionTime >= CONVERT(datetime2(3), @Since, 126);
ELSE IF COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL
    EXEC sp_executesql N'SELECT CollectionId, CollectionTime, Status, Source FROM sidata.Collection WHERE Kind = @Kind AND CollectionTime >= CONVERT(datetime2(3), @Since, 126)', N'@Kind nvarchar(16), @Since nvarchar(40)', @Kind = @Kind, @Since = @Since;
ELSE EXEC sp_executesql N'SELECT CollectionId, CollectionTime, Status, Source, CASE WHEN RetiredAt IS NULL THEN 0 ELSE 1 END AS Retired FROM sidata.Collection WHERE Kind = @Kind AND CollectionTime >= CONVERT(datetime2(3), @Since, 126)', N'@Kind nvarchar(16), @Since nvarchar(40)', @Kind = @Kind, @Since = @Since;
"@
}

function Get-SIDataRunUpsertSql {
    @'
IF NOT EXISTS (SELECT 1 FROM sidata.Run WHERE RunId = @RunId)
INSERT sidata.Run (RunId, Engine, CollectionTime, Verdict, StartedAt, EndedAt, SolutionVersion)
VALUES (@RunId, @Engine, CONVERT(datetime2(3), @CollectionTime, 126), @Verdict,
        CONVERT(datetime2(3), NULLIF(@StartedAt, ''), 126), CONVERT(datetime2(3), NULLIF(@EndedAt, ''), 126), NULLIF(@SolutionVersion, ''));
'@
}

function Get-SIDataNewCollectionSql {
    # Sent again after a lost answer (New-SIDataSqlInvoke sets the mark): the row this very call stored is answered, it is not made twice.
    @'
IF 0 /*sent before*/ = 1 AND EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionTime = CONVERT(datetime2(3), @CollectionTime, 126) AND c.Kind = @Kind AND c.Status = 'Loading'
    AND ISNULL(c.RunId, '') = ISNULL(@RunId, '') AND NOT EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId))
BEGIN
    SELECT c.CollectionId FROM sidata.Collection AS c WHERE c.CollectionTime = CONVERT(datetime2(3), @CollectionTime, 126) AND c.Kind = @Kind;
    RETURN;
END;
INSERT sidata.Collection (CollectionTime, Kind, RunId, Status, SolutionVersion)
OUTPUT inserted.CollectionId
VALUES (CONVERT(datetime2(3), @CollectionTime, 126), @Kind, NULLIF(@RunId, ''), 'Loading', NULLIF(@SolutionVersion, ''));
'@
}

function Get-SIDataCompleteCollectionSql {
    # Only a 'Loading' collection whose finding count equals what Log Analytics held is marked complete -- and never as long as a
    # carry of it is pending (#1323 review: sidata.ViewState 'carry:<collection>', Get-SIDataCarrySql in SI-DataSync.ps1).
    @'
UPDATE sidata.Collection SET Status = 'Complete', [Rows] = @Rows, LoadedAt = SYSUTCDATETIME()
WHERE CollectionId = @CollectionId AND Status = 'Loading'
  AND (SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = @CollectionId) = @Rows
  AND (OBJECT_ID(N'sidata.ViewState') IS NULL OR NOT EXISTS (SELECT 1 FROM sidata.ViewState v WHERE v.Name = N'carry:' + CONVERT(nvarchar(20), CONVERT(int, @CollectionId))));
DECLARE @n int = @@ROWCOUNT;
-- sent again after a lost answer: marked by the first try, with the same count = marked
IF @n = 0 AND 0 /*sent before*/ = 1 AND EXISTS (SELECT 1 FROM sidata.Collection WHERE CollectionId = @CollectionId AND Status = 'Complete' AND [Rows] = @Rows) SET @n = 1;
SELECT @n;
'@
}

function Get-SIDataInsertFindingSql {
    # (a severity longer than its column is left empty: a part of it is another word, that no list or count knows)
    @'
SET XACT_ABORT ON;
BEGIN TRAN;
INSERT sidata.Finding (CollectionId, AssetKey, AssetName, ReportName, SecurityDomain, ConfigurationId, Cve, Title, Severity, Tier, RiskScore, DetailJson,
                       ExemptionId, ExemptedUntil, ExemptionRequestId)
SELECT @CollectionId, NULLIF(j.AssetKey, ''), NULLIF(j.AssetName, ''), NULLIF(j.ReportName, ''), NULLIF(j.SecurityDomain, ''),
       NULLIF(j.ConfigurationId, ''), NULLIF(j.Cve, ''), NULLIF(j.Title, ''), CASE WHEN DATALENGTH(j.SeverityWhole) <= 60 THEN NULLIF(j.Severity, '') END, j.Tier, j.RiskScore, j.DetailJson,
       j.ExemptionId, CONVERT(datetime2(0), NULLIF(j.ExemptedUntil, ''), 126), j.ExemptionRequestId
FROM OPENJSON(@j) WITH (AssetKey nvarchar(400), AssetName nvarchar(400), ReportName nvarchar(256), SecurityDomain nvarchar(128),
                        ConfigurationId nvarchar(256), Cve nvarchar(100), Title nvarchar(1000), Severity nvarchar(30), SeverityWhole nvarchar(max) '$.Severity', Tier tinyint,
                        RiskScore float, DetailJson nvarchar(max), ExemptionId bigint, ExemptedUntil nvarchar(40), ExemptionRequestId bigint) j;
DECLARE @n int = @@ROWCOUNT;
COMMIT;
SELECT @n;
'@
}

function Get-SIDataFindingTierFromAssetSql {
    <#
        A finding loaded WITHOUT a tier, on an asset that HAS one, takes its asset's tier (one collection). The row came
        from a report whose own link to the profile missed (measured 2026-10-05: an attack-path report returned the same
        asset twice, with Tier 3 on one row and none on the other) -- the finding was then "Unclassified" while its asset
        was Tier 3 on the Tier board. A finding's tier is its asset's tier, so the two can no longer disagree.
        Runs after the assets are written and before the collection is completed (the daily aggregates read it after).
    #>
    @'
SET XACT_ABORT ON;
UPDATE f SET f.Tier = a.Tier
FROM sidata.Finding AS f JOIN sidata.Asset AS a ON a.AssetKey = f.AssetKey
WHERE f.CollectionId = @CollectionId AND f.Tier IS NULL AND a.Tier IS NOT NULL;
SELECT @@ROWCOUNT;
'@
}

function Get-SIDataInsertRecommendationSql {
    @'
SET XACT_ABORT ON;
BEGIN TRAN;
INSERT sidata.Recommendation (CollectionId, AssetKey, RecommendationId, Name, Severity, Tier, DetailJson)
SELECT @CollectionId, NULLIF(j.AssetKey, ''), NULLIF(j.RecommendationId, ''), NULLIF(j.Name, ''), NULLIF(j.Severity, ''), j.Tier, j.DetailJson
FROM OPENJSON(@j) WITH (AssetKey nvarchar(400), RecommendationId nvarchar(400), Name nvarchar(1000), Severity nvarchar(30), Tier tinyint,
                        DetailJson nvarchar(max)) j;
DECLARE @n int = @@ROWCOUNT;
COMMIT;
SELECT @n;
'@
}

function Get-SIDataUpsertAssetSql {
    # Current state: a newer sighting moves LastSeen forward, never back; a value missing this time keeps the old one.
    @'
SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @a TABLE (AssetKey nvarchar(400) PRIMARY KEY, AssetName nvarchar(400), AssetKind nvarchar(16), AssetKinds nvarchar(64), Tier tinyint,
                  KeySource nvarchar(16), LastSeen datetime2(3), PropertiesJson nvarchar(max));
INSERT @a SELECT j.AssetKey, NULLIF(j.AssetName, ''), NULLIF(j.AssetKind, ''), NULLIF(j.AssetKinds, ''), j.Tier, j.KeySource, CONVERT(datetime2(3), j.LastSeen, 126), j.PropertiesJson
FROM OPENJSON(@j) WITH (AssetKey nvarchar(400), AssetName nvarchar(400), AssetKind nvarchar(16), AssetKinds nvarchar(64), Tier tinyint, KeySource nvarchar(16),
                        LastSeen nvarchar(40), PropertiesJson nvarchar(max)) j;
UPDATE t SET AssetName = COALESCE(s.AssetName, t.AssetName), AssetKind = COALESCE(s.AssetKind, t.AssetKind),
             AssetKinds = COALESCE(s.AssetKinds, t.AssetKinds), Tier = COALESCE(s.Tier, t.Tier),
             KeySource = s.KeySource, LastSeen = CASE WHEN s.LastSeen > t.LastSeen THEN s.LastSeen ELSE t.LastSeen END,
             PropertiesJson = COALESCE(s.PropertiesJson, t.PropertiesJson), UpdatedAt = SYSUTCDATETIME()
FROM sidata.Asset t JOIN @a s ON s.AssetKey = t.AssetKey;
INSERT sidata.Asset (AssetKey, AssetName, AssetKind, AssetKinds, Tier, KeySource, FirstSeen, LastSeen, PropertiesJson)
SELECT s.AssetKey, s.AssetName, s.AssetKind, s.AssetKinds, s.Tier, s.KeySource, s.LastSeen, s.LastSeen, s.PropertiesJson
FROM @a s WHERE NOT EXISTS (SELECT 1 FROM sidata.Asset t WHERE t.AssetKey = s.AssetKey);
COMMIT;
SELECT COUNT(*) FROM @a;
'@
}

function Get-SIDataUpsertIdentifierSql {
    @'
SET XACT_ABORT ON;
BEGIN TRAN;
DECLARE @i TABLE (AssetKey nvarchar(400), IdentifierType nvarchar(64), IdentifierValue nvarchar(256), SeenAt datetime2(3));
INSERT @i SELECT j.AssetKey, j.IdentifierType, j.IdentifierValue, CONVERT(datetime2(3), j.SeenAt, 126)
FROM OPENJSON(@j) WITH (AssetKey nvarchar(400), IdentifierType nvarchar(64), IdentifierValue nvarchar(256), SeenAt nvarchar(40)) j;
UPDATE t SET LastSeen = CASE WHEN s.SeenAt > t.LastSeen THEN s.SeenAt ELSE t.LastSeen END
FROM sidata.AssetIdentifier t JOIN @i s ON s.AssetKey = t.AssetKey AND s.IdentifierType = t.IdentifierType AND s.IdentifierValue = t.IdentifierValue;
INSERT sidata.AssetIdentifier (AssetKey, IdentifierType, IdentifierValue, FirstSeen, LastSeen)
SELECT s.AssetKey, s.IdentifierType, s.IdentifierValue, s.SeenAt, s.SeenAt
FROM @i s WHERE NOT EXISTS (SELECT 1 FROM sidata.AssetIdentifier t
                            WHERE t.AssetKey = s.AssetKey AND t.IdentifierType = s.IdentifierType AND t.IdentifierValue = s.IdentifierValue);
COMMIT;
SELECT COUNT(*) FROM @i;
'@
}

function Get-SIDataScoreMaxColumnSql {
    <#
        #245 -- adds FindingDaily.ScoreMax (the highest finding score per group) to a database set up before it existed.
        The SAME guarded, additive statement as sql/si-data-schema.sql, run before the aggregate is written, so a
        customer database does not need setup run again for the column to appear. Never alters or drops anything.
    #>
    "IF COL_LENGTH('sidata.FindingDaily', 'ScoreMax') IS NULL ALTER TABLE sidata.FindingDaily ADD ScoreMax FLOAT NULL; SELECT 1;"
}

function Get-SIDataExemptionColumnsSql {
    <#
        #264 -- the exemption MARK on sidata.Finding (ExemptionId, ExemptedUntil, ExemptionRequestId) and
        Collection.ExemptedDerivedAt, added to a database set up before they existed: the SAME guarded, additive statements
        as sql/si-data-schema.sql, run before a collection is loaded, so every finding lands with its mark even before setup
        is run again. Also sidata.Asset.AssetKinds (#431, every kind a CI is made of), which the asset upsert writes.
        Never alters or drops anything. (The counted twin TABLES come with setup; see
        Get-SIDataExemptedSchemaCheckSql.)
    #>
    @'
IF COL_LENGTH('sidata.Finding', 'ExemptionId') IS NULL ALTER TABLE sidata.Finding ADD ExemptionId BIGINT NULL;
IF COL_LENGTH('sidata.Finding', 'ExemptedUntil') IS NULL ALTER TABLE sidata.Finding ADD ExemptedUntil DATETIME2(0) NULL;
IF COL_LENGTH('sidata.Finding', 'ExemptionRequestId') IS NULL ALTER TABLE sidata.Finding ADD ExemptionRequestId BIGINT NULL;
IF COL_LENGTH('sidata.Collection', 'ExemptedDerivedAt') IS NULL ALTER TABLE sidata.Collection ADD ExemptedDerivedAt DATETIME2(0) NULL;
IF COL_LENGTH('sidata.Asset', 'AssetKinds') IS NULL ALTER TABLE sidata.Asset ADD AssetKinds NVARCHAR(64) NULL;
SELECT 1;
'@
}

function Get-SIDataPartialTableSql {
    <#
        A collection an Admin RELEASED although its run was not shown complete (Operations > Guards (safety checks), "Release: load this
        collection anyway") is loaded ONCE and MARKED PARTIAL here (sidata.CollectionPartial: the reason, who released it,
        when) -- the web app shows a "partial" badge wherever the collection is used (working rule 4: a partial result is
        never shown as whole). The SAME guarded, additive statement as sql/si-data-schema.sql, run before such a load, so a
        database does not need setup run again for it. Never alters or drops anything.
    #>
    @'
IF OBJECT_ID('sidata.CollectionPartial') IS NULL
CREATE TABLE sidata.CollectionPartial (
    CollectionId     INT            NOT NULL CONSTRAINT PK_CollectionPartial PRIMARY KEY,
    Reason           NVARCHAR(2000) NULL,
    ReleasedBy       NVARCHAR(256)  NULL,
    ReleasedUtc      DATETIME2(0)   NULL,
    MarkedUtc        DATETIME2(0)   NOT NULL CONSTRAINT DF_CollectionPartial_MarkedUtc DEFAULT SYSUTCDATETIME()
);
SELECT 1;
'@
}

function Get-SIDataMarkPartialSql {
    <# One released collection, just loaded, marked partial (once); marks of collections that are gone are cleared. #>
    @'
DELETE FROM sidata.CollectionPartial WHERE NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = sidata.CollectionPartial.CollectionId);
IF NOT EXISTS (SELECT 1 FROM sidata.CollectionPartial WHERE CollectionId = @CollectionId)
INSERT sidata.CollectionPartial (CollectionId, Reason, ReleasedBy, ReleasedUtc)
VALUES (@CollectionId, LEFT(@Reason, 2000), NULLIF(@By, ''), TRY_CONVERT(datetime2(0), NULLIF(@ReleasedUtc, ''), 126));
SELECT 1;
'@
}

function Get-SIDataFindingDailySql {
    <#
        The day's aggregate = the LATEST complete Detailed collection of that day, replacing whatever the day held.
        Per group: findings, assets, the score total (kept ONLY so an average can be formed: ScoreTotal / Findings) and
        the HIGHEST finding score (ScoreMax, #245). The web app shows the average and the highest, never the total.
        -Counted (#264): the same day into sidata.FindingDailyCounted over the findings WITHOUT an exemption mark -- the
        counted twin a dashboard reads when exempted findings are not counted.
    #>
    param([switch]$Counted)
    $table = 'FindingDaily'; $mark = ''; $assets = 'AssetDaily'
    if ($Counted) { $table = 'FindingDailyCounted'; $mark = ' AND f.ExemptionId IS NULL'; $assets = 'AssetDailyCounted' }
    # #295: in the same transaction, the day's DISTINCT assets at every grain (sidata.AssetDaily, a CUBE of the four
    # columns) -- the per-group Assets above is distinct only within its own group and must never be added up. Only where
    # the table exists (the data sync adds it, Get-SIDataAssetDailyTablesSql): deferred name resolution, never executed
    # otherwise.
    (@'
SET XACT_ABORT ON;
DECLARE @d date = CONVERT(date, @Day, 126);
DECLARE @c int = (SELECT TOP (1) CollectionId FROM sidata.Collection
                  WHERE Kind = 'Detailed' AND Status = 'Complete' AND CollectionTime >= @d AND CollectionTime < DATEADD(day, 1, @d)
                  ORDER BY CollectionTime DESC);
-- #717: the day's collection had its finding rows removed by the retention -- its stored day totals are what is left of
-- it, so they are KEPT as they are (never recomputed from no rows)
IF @c IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL
BEGIN
    DECLARE @gone int = 0;
    EXEC sp_executesql N'SELECT @g = COUNT(*) FROM sidata.Collection WHERE CollectionId = @c AND RetiredAt IS NOT NULL', N'@c int, @g int OUTPUT', @c = @c, @g = @gone OUTPUT;
    IF @gone > 0 BEGIN SELECT 0; RETURN; END
END
BEGIN TRAN;
DELETE FROM sidata.{TABLE} WHERE [Day] = @d;
-- #855: the CI lifecycle is a KEY of every row (an asset has exactly one lifecycle, so the distinct assets of two lifecycles
-- add up); a view reads the lifecycle a person chose (default: active)
INSERT sidata.{TABLE} ([Day], CollectionId, Tier, Severity, SecurityDomain, ReportName, Findings, Assets, ScoreTotal, ScoreMax, CiLifecycle)
SELECT @d, @c, f.Tier, ISNULL(f.Severity, ''), ISNULL(f.SecurityDomain, ''), ISNULL(f.ReportName, ''),
       COUNT(*), COUNT(DISTINCT f.AssetKey), ISNULL(SUM(f.RiskScore), 0), MAX(f.RiskScore), f.CiLifecycle
FROM sidata.Finding f
WHERE @c IS NOT NULL AND f.CollectionId = @c{MARK}
GROUP BY f.CiLifecycle, f.Tier, ISNULL(f.Severity, ''), ISNULL(f.SecurityDomain, ''), ISNULL(f.ReportName, '');
DECLARE @n int = @@ROWCOUNT;
IF OBJECT_ID('sidata.{ASSETS}') IS NOT NULL
BEGIN
    DELETE FROM sidata.{ASSETS} WHERE [Day] = @d;
    -- GroupingId stays the CUBE of the four columns; the lifecycle is never grouped away
    INSERT sidata.{ASSETS} ([Day], CollectionId, GroupingId, Tier, Severity, SecurityDomain, ReportName, Assets, CiLifecycle)
    SELECT @d, @c, GROUPING_ID(g.Tier, g.Sev, g.Dom, g.Rep), g.Tier, g.Sev, g.Dom, g.Rep, COUNT(DISTINCT g.AssetKey), g.Lc
    FROM (SELECT f.Tier, ISNULL(f.Severity, '') AS Sev, ISNULL(f.SecurityDomain, '') AS Dom, ISNULL(f.ReportName, '') AS Rep, f.AssetKey, f.CiLifecycle AS Lc
          FROM sidata.Finding f WHERE @c IS NOT NULL AND f.CollectionId = @c{MARK}) AS g
    GROUP BY g.Lc, CUBE (g.Tier, g.Sev, g.Dom, g.Rep);
END;
COMMIT;
SELECT @n;
'@).Replace('{TABLE}', $table).Replace('{MARK}', $mark).Replace('{ASSETS}', $assets)
}

function Get-SIDataAssetDailyTablesSql {
    <#
        #295 -- adds sidata.AssetDaily and its counted twin (the distinct assets at every grain) to a database set up before
        they existed: the SAME guarded, additive statements as sql/si-data-schema.sql, so a customer database does not need
        setup run again. Never alters or drops anything.
    #>
    $parts = foreach ($t in 'AssetDaily', 'AssetDailyCounted') {
@"
IF OBJECT_ID('sidata.$t') IS NULL
CREATE TABLE sidata.$t (
    AssetDailyId     BIGINT IDENTITY(1, 1) NOT NULL CONSTRAINT PK_$t PRIMARY KEY NONCLUSTERED,
    [Day]            DATE           NOT NULL,
    CollectionId     INT            NOT NULL CONSTRAINT FK_$($t)_Collection REFERENCES sidata.Collection (CollectionId),
    GroupingId       TINYINT        NOT NULL,
    Tier             TINYINT        NULL,
    Severity         NVARCHAR(30)   NULL,
    SecurityDomain   NVARCHAR(128)  NULL,
    ReportName       NVARCHAR(256)  NULL,
    Assets           INT            NOT NULL
);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'CX_$($t)_Day' AND object_id = OBJECT_ID('sidata.$t'))
CREATE CLUSTERED INDEX CX_$($t)_Day ON sidata.$t ([Day], GroupingId);
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = 'IX_$($t)_Collection' AND object_id = OBJECT_ID('sidata.$t'))
CREATE INDEX IX_$($t)_Collection ON sidata.$t (CollectionId);
"@
    }
    ($parts -join "`n") + "`nSELECT 1;"
}

function Get-SIDataAssetDailyPendingSql {
    <#
        #295 -- the days whose FindingDaily has rows but whose distinct-asset grains (AssetDaily) were never computed: every
        day loaded before the table existed. The data sync recomputes each such day once (Get-SIDataFindingDailySql, and its
        counted twin where the day's collection has twins). Nothing when the table does not exist yet.
    #>
    @'
DECLARE @q nvarchar(max) = N'SELECT CAST(NULL AS nvarchar(10)) AS [Day], CAST(0 AS bit) AS Counted WHERE 1 = 0';
IF OBJECT_ID('sidata.AssetDaily') IS NOT NULL
    SET @q += N' UNION SELECT DISTINCT CONVERT(nvarchar(10), fd.[Day], 23), CAST(0 AS bit) FROM sidata.FindingDaily AS fd
                 WHERE NOT EXISTS (SELECT 1 FROM sidata.AssetDaily AS ad WHERE ad.[Day] = fd.[Day])';
IF OBJECT_ID('sidata.AssetDailyCounted') IS NOT NULL AND OBJECT_ID('sidata.FindingDailyCounted') IS NOT NULL
    SET @q += N' UNION SELECT DISTINCT CONVERT(nvarchar(10), fc.[Day], 23), CAST(1 AS bit) FROM sidata.FindingDailyCounted AS fc
                 WHERE NOT EXISTS (SELECT 1 FROM sidata.AssetDailyCounted AS ac WHERE ac.[Day] = fc.[Day])';
SET @q += N' ORDER BY 1, 2';
EXEC sp_executesql @q;
'@
}

# ------------------------------------------------------------------------------------------------------------------
#  #855 W10 THE CI LIFECYCLE ON EVERY FINDING (sql\si-data-schema.sql "THE CI LIFECYCLE ON EVERY FINDING")
# ------------------------------------------------------------------------------------------------------------------
#  Owner 2026-10-21: "we need to be able to trust all data" / "default filter is active, so it should be active only". Risk
#  Analysis keeps producing findings for CIs that are not seen or retired; what a view counts is decided by the CI's lifecycle
#  (sidata.Ci.Lifecycle, the CI build's -- the settings in force), never by a day count of the view's own. Each finding of a
#  collection is stamped with its CI's lifecycle when the collection is stored, BEFORE it is marked complete and before any
#  aggregate is built from it, set-based in FindingId ranges sized from their measured time. A collection stored before the
#  column existed is unstamped (every finding counts as active, as before); the newest one is stamped ONCE and derived again
#  (Invoke-SIDataCiLifecycleRestamp), so the views are right from the first data sync after the update.

# the derived tables that carry the lifecycle as a key / a column (the schema file's list; the data sync adds the columns too)
$script:SIDataCiLifecycleTables = @('FindingDaily', 'FindingDailyCounted', 'AssetDaily', 'AssetDailyCounted', 'FindingPivotCell', 'FindingPivotCellCounted',
                                     'PivotCell', 'AssetRiskSummary', 'AssetRiskSummaryCounted', 'Tier0Asset', 'Tier0AssetCounted', 'CiFindingSummary')

function Get-SIDataCiLifecycleColumnsSql {
    <#
        The lifecycle columns -- the SAME guarded, additive statements as sql\si-data-schema.sql (a test holds the two equal),
        so the data sync of an install whose schema was applied before them adds them itself. A column add is metadata only.
        Never alters or drops anything.
    #>
    $l = New-Object System.Collections.Generic.List[string]
    $l.Add("IF COL_LENGTH('sidata.Finding', 'CiLifecycle') IS NULL ALTER TABLE sidata.Finding ADD CiLifecycle NVARCHAR(16) NULL;")
    $l.Add("IF COL_LENGTH('sidata.Collection', 'CiLifecycleAt') IS NULL ALTER TABLE sidata.Collection ADD CiLifecycleAt DATETIME2(0) NULL;")
    foreach ($t in $script:SIDataCiLifecycleTables) {
        if ($t -eq 'FindingDaily') { $l.Add("IF COL_LENGTH('sidata.FindingDaily', 'CiLifecycle') IS NULL ALTER TABLE sidata.FindingDaily ADD CiLifecycle NVARCHAR(16) NULL;"); continue }
        $l.Add("IF COL_LENGTH('sidata.$t', 'CiLifecycle') IS NULL AND OBJECT_ID('sidata.$t') IS NOT NULL ALTER TABLE sidata.$t ADD CiLifecycle NVARCHAR(16) NULL;")
        if ($t -like 'AssetRiskSummary*') { $l.Add("IF COL_LENGTH('sidata.$t', 'Unclassified') IS NULL AND OBJECT_ID('sidata.$t') IS NOT NULL ALTER TABLE sidata.$t ADD Unclassified BIGINT NULL;") }
    }
    # W9: the vulnerabilities' closes by reason
    foreach ($c in 'ClosedFixed', 'ClosedRetired', 'ClosedOther', 'ClosedReportChanged') { $l.Add("IF COL_LENGTH('sidata.VulnLifecycleDaily', '$c') IS NULL ALTER TABLE sidata.VulnLifecycleDaily ADD $c INT NULL;") }
    ($l -join "`r`n") + "`r`nSELECT 1;"
}

function Get-SIDataCiLifecycleReadySql {
    <# 1 when the findings carry the lifecycle column and the CIs exist to stamp it from; else 0. #>
    "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'CiLifecycle') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'CiLifecycleAt') IS NOT NULL AND OBJECT_ID('sidata.Ci') IS NOT NULL AND OBJECT_ID('sidata.CiLink') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataCiLifecycleStampSql {
    <#
        One FindingId range (@After, @Upto] of one collection: each finding's CI lifecycle, from the CI the key figures resolve
        (SI-DataKeyFigures.ps1): the CI whose id is the finding's AssetKey, else the CI that carries the AssetKey as a linked
        object (sidata.CiLink.NativeId, the primary and newest link first). A CI without a lifecycle is active; a finding no CI
        carries is left NULL (not known to be gone: counted as active). Resolved ONCE per distinct asset of the range, then
        one set-based update of only the rows whose value differs. Answers the rows written.
    #>
    @'
SET NOCOUNT ON;
CREATE TABLE #m (AssetKey NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Lc NVARCHAR(16) COLLATE DATABASE_DEFAULT NULL);
INSERT #m (AssetKey, Lc)
SELECT a.AssetKey,
       CASE WHEN ci.CiId IS NOT NULL THEN ISNULL(NULLIF(ci.Lifecycle, N''), N'active')
            WHEN lk.CiId IS NOT NULL THEN ISNULL(NULLIF(lk.Lifecycle, N''), N'active') END
FROM (SELECT DISTINCT f.AssetKey FROM sidata.Finding AS f
      WHERE f.CollectionId = @CollectionId AND f.FindingId > @After AND f.FindingId <= @Upto AND f.AssetKey IS NOT NULL) AS a
LEFT JOIN sidata.Ci AS ci ON LEN(a.AssetKey) <= 64 AND ci.CiId = a.AssetKey
OUTER APPLY (SELECT TOP (1) l.CiId, c2.Lifecycle FROM sidata.CiLink AS l JOIN sidata.Ci AS c2 ON c2.CiId = l.CiId
             WHERE ci.CiId IS NULL AND LEN(a.AssetKey) <= 450 AND l.NativeId = LOWER(a.AssetKey)
             ORDER BY l.IsPrimary DESC, l.LastSeen DESC) AS lk;
UPDATE f SET CiLifecycle = m.Lc
FROM sidata.Finding AS f
JOIN #m AS m ON m.AssetKey = f.AssetKey
WHERE f.CollectionId = @CollectionId AND f.FindingId > @After AND f.FindingId <= @Upto
  AND (f.CiLifecycle IS NULL AND m.Lc IS NOT NULL OR f.CiLifecycle IS NOT NULL AND m.Lc IS NULL OR f.CiLifecycle <> m.Lc);
SELECT @@ROWCOUNT;
'@
}

function Get-SIDataCiLifecycleStampedSql {
    <# The collection's findings are stamped (Collection.CiLifecycleAt). #>
    "UPDATE sidata.Collection SET CiLifecycleAt = SYSUTCDATETIME() WHERE CollectionId = @CollectionId; SELECT @@ROWCOUNT;"
}

function Invoke-SIDataCiLifecycleStamp {
    <#
        Stamps ONE collection's findings with their CI's lifecycle (Get-SIDataCiLifecycleStampSql) in FindingId ranges sized
        from their measured time and paced by the database's load (as the derive), then CiLifecycleAt. A database without the
        column or the CIs stamps nothing (answers -1). Returns the rows written.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId, [ref]$BatchSize, [long]$TargetMs = 5000)
    if (([int](& $Invoke (Get-SIDataCiLifecycleReadySql) @{} 'scalar')) -ne 1) { return -1L }
    $bRaw = & $Invoke (Get-SIDataFindingBoundsSql) @{ CollectionId = $CollectionId } 'reader'
    $b = @($bRaw) | Select-Object -First 1
    $done = 0L
    if ($b -and $null -ne $b['Lo'] -and -not ($b['Lo'] -is [System.DBNull])) {
        $lo = [long]$b['Lo']; $hi = [long]$b['Hi']
        $size = [long]50000; if ($BatchSize -and $BatchSize.Value -gt 0) { $size = [long]$BatchSize.Value }
        $after = $lo - 1
        $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
        $sql = Get-SIDataCiLifecycleStampSql
        while ($after -lt $hi) {
            if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs; if ($pace.Shrink) { $size = [Math]::Max(500L, [long][Math]::Floor($size / 2)) } }
            $upto = [Math]::Min($hi, $after + $size)
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $done += [long](& $Invoke $sql @{ CollectionId = $CollectionId; After = $after; Upto = $upto } 'scalar')
            $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
            $after = $upto
            $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 500
        }
        if ($BatchSize) { $BatchSize.Value = $size }
    }
    [void](& $Invoke (Get-SIDataCiLifecycleStampedSql) @{ CollectionId = $CollectionId } 'scalar')
    $done
}

function Get-SIDataCiLifecycleRestampSql {
    <#
        The collections the views open by default that were stored before the lifecycle was stamped: the newest complete
        Detailed collection and the published one (sidata.PublishedRun), when their CiLifecycleAt is empty. Older collections
        stay as they were (their findings count as active -- their trend days are what they were). Never a retired collection.
        3.1.66 S0-6: within the build scope (SI-DataBuildRule.ps1) -- the run stamps the newest one, the idle mode the published one.
    #>
    $live = Get-SIDataLiveFilter -Alias 'c'
    if (Get-Command -Name Get-SIDataBuildScope -ErrorAction SilentlyContinue) { if ((Get-SIDataBuildScope) -ne 'all') { $live += Get-SIDataBuildFilter -Alias 'c' } }
    @"
SELECT c.CollectionId, CONVERT(nvarchar(10), c.CollectionTime, 23) AS [Day], c.CollectionTime
FROM sidata.Collection AS c
WHERE c.Kind = 'Detailed' AND c.Status = 'Complete' AND c.CiLifecycleAt IS NULL$live
  AND (c.CollectionId = (SELECT TOP (1) n.CollectionId FROM sidata.Collection AS n WHERE n.Kind = 'Detailed' AND n.Status = 'Complete' ORDER BY n.CollectionTime DESC)
       OR (OBJECT_ID('sidata.PublishedRun') IS NOT NULL AND c.CollectionId IN (SELECT p.DetailedCollectionId FROM sidata.PublishedRun AS p WHERE p.Name = N'current')))
ORDER BY c.CollectionTime DESC
"@
}

function Get-SIDataCiLifecycleRederiveSql {
    <#
        A collection stamped after it was derived is derived again: its views' data (DerivedAt -- the facets, and through it
        every per-collection aggregate, the prepared context, the summaries, the remediations and the key figures, which are
        built again when they are older than the derive) and its departments (ResolvedVersion). Its day's FindingDaily is
        worked out again by the caller.
    #>
    "UPDATE sidata.Collection SET DerivedAt = NULL, ResolvedVersion = NULL WHERE CollectionId = @CollectionId; SELECT @@ROWCOUNT;"
}

function Invoke-SIDataCiLifecycleRestamp {
    <#
    .SYNOPSIS  Stamps the newest and the published collection once when they were stored before the lifecycle was stamped, and
               marks them to be derived again by this run's own steps. Never throws.
    .NOTES     Returns @{ Status; Collections; Findings }. Bounded: at most these two collections, ever once each.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log)
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    try {
        if (([int](& $Invoke (Get-SIDataCiLifecycleReadySql) @{} 'scalar')) -ne 1) { return [pscustomobject]@{ Status = 'no-schema'; Collections = 0; Findings = 0 } }
        $pending = @(@(& $Invoke (Get-SIDataCiLifecycleRestampSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ })
        if ($pending.Count -eq 0) { return [pscustomobject]@{ Status = 'ok'; Collections = 0; Findings = 0 } }
        if ($DryRun) {
            & $Log 'INFO' ("lifecycle   : {0} collection(s) would be stamped with their CIs' lifecycle and derived again; nothing is written." -f $pending.Count)
            return [pscustomobject]@{ Status = 'dry-run'; Collections = 0; Findings = 0; Pending = $pending.Count }
        }
        $n = 0L; $bs = [long]0
        foreach ($p in $pending) {
            $cid = [int]$p['CollectionId']
            $n += [long](Invoke-SIDataCiLifecycleStamp -Invoke $Invoke -CollectionId $cid -BatchSize ([ref]$bs))
            [void](& $Invoke (Get-SIDataCiLifecycleRederiveSql) @{ CollectionId = $cid } 'scalar')
            [void](Invoke-SIDataFindingDaily -Invoke $Invoke -Day ([string]$p['Day']))
        }
        & $Log 'OK' ("lifecycle   : {0} collection(s) stamped with their CIs' lifecycle ({1} finding row(s)) -- their views are worked out again in this run, active CIs by default" -f $pending.Count, $n)
        [pscustomobject]@{ Status = 'ok'; Collections = $pending.Count; Findings = $n; Stamped = @($pending | ForEach-Object { [int]$_['CollectionId'] }) }
    } catch {
        & $Log 'WARN' ("lifecycle   : the CIs' lifecycle was not stamped on the newest collection this run -- {0}. It is tried again on the next run; until then its findings count as active." -f $_.Exception.Message)
        [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message; Collections = 0; Findings = 0 }
    }
}

function Get-SIDataVulnLifecycleSql {
    <#
        Every day from the first close-loop event to today: opened, closed (by SI or an engineer), reopened, and the
        number open at the end of the day (a running sum of the state changes). -1 when the close-loop is not installed.
        #855 W9: the closes split by reason -- fixed (Remediated), asset retired (AssetRetired), any other reason.
    #>
    @'
SET XACT_ABORT ON;
IF OBJECT_ID('vuln.VulnerabilityEvent') IS NULL BEGIN SELECT -1; RETURN; END;
DECLARE @first date = (SELECT CAST(MIN([At]) AS date) FROM vuln.VulnerabilityEvent);
DECLARE @last date = CAST(SYSUTCDATETIME() AS date);
IF @first IS NULL BEGIN SELECT 0; RETURN; END;
CREATE TABLE #lc ([Day] date PRIMARY KEY, Opened int, Closed int, Reopened int, OpenAtEndOfDay int, ClosedFixed int, ClosedRetired int, ClosedOther int);
WITH firstopen AS (
    -- #292: THE BASELINE. The first snapshot a source sent is what was already there, not what is new: its Open
    -- events (the source's first run, or its first day when the run is not recorded) count toward the open total but
    -- never as "opened". Without this every finding of the connector's first snapshot read as new for a week.
    SELECT i.Source, MIN(e.[At]) AS FirstAt
    FROM vuln.VulnerabilityEvent AS e JOIN vuln.VulnerabilityItem AS i ON i.SysId = e.SysId
    WHERE e.Action = 'Open'
    GROUP BY i.Source
), baseline AS (
    SELECT f.Source, f.FirstAt,
           (SELECT TOP (1) e2.RunId FROM vuln.VulnerabilityEvent AS e2 JOIN vuln.VulnerabilityItem AS i2 ON i2.SysId = e2.SysId
             WHERE i2.Source = f.Source AND e2.Action = 'Open' AND e2.[At] = f.FirstAt) AS RunId
    FROM firstopen AS f
), ev AS (
    SELECT CAST(e.[At] AS date) AS [Day],
           SUM(CASE WHEN e.Action = 'Open'
                     AND NOT (b.Source IS NOT NULL AND ((b.RunId IS NOT NULL AND e.RunId = b.RunId)
                                                     OR (b.RunId IS NULL AND CAST(e.[At] AS date) = CAST(b.FirstAt AS date))))
                    THEN 1 ELSE 0 END) AS Opened,
           SUM(CASE WHEN e.Action IN ('Close', 'EngineerClose') THEN 1 ELSE 0 END) AS Closed,
           -- #855 W9: a close is FIXED only when its reason is Remediated; an asset that retired is not fixed work, nor is any other reason
           SUM(CASE WHEN e.Action IN ('Close', 'EngineerClose') AND LEFT(ISNULL(e.Reason, N''), CHARINDEX(N':', ISNULL(e.Reason, N'') + N':') - 1) = N'Remediated' THEN 1 ELSE 0 END) AS ClosedFixed,
           SUM(CASE WHEN e.Action IN ('Close', 'EngineerClose') AND LEFT(ISNULL(e.Reason, N''), CHARINDEX(N':', ISNULL(e.Reason, N'') + N':') - 1) = N'AssetRetired' THEN 1 ELSE 0 END) AS ClosedRetired,
           SUM(CASE WHEN e.Action = 'Reopen' THEN 1 ELSE 0 END) AS Reopened,
           SUM(CASE WHEN e.ToState = 'Open' AND ISNULL(e.FromState, '') <> 'Open' THEN 1
                    WHEN e.FromState = 'Open' AND ISNULL(e.ToState, '') <> 'Open' THEN -1 ELSE 0 END) AS Delta
    FROM vuln.VulnerabilityEvent AS e
    LEFT JOIN vuln.VulnerabilityItem AS i ON i.SysId = e.SysId
    LEFT JOIN baseline AS b ON b.Source = i.Source
    GROUP BY CAST(e.[At] AS date)
), cal AS (
    SELECT @first AS [Day] UNION ALL SELECT DATEADD(day, 1, [Day]) FROM cal WHERE [Day] < @last
)
INSERT #lc ([Day], Opened, Closed, Reopened, OpenAtEndOfDay, ClosedFixed, ClosedRetired, ClosedOther)
SELECT cal.[Day], ISNULL(ev.Opened, 0), ISNULL(ev.Closed, 0), ISNULL(ev.Reopened, 0),
       SUM(ISNULL(ev.Delta, 0)) OVER (ORDER BY cal.[Day] ROWS UNBOUNDED PRECEDING),
       ISNULL(ev.ClosedFixed, 0), ISNULL(ev.ClosedRetired, 0), ISNULL(ev.Closed, 0) - ISNULL(ev.ClosedFixed, 0) - ISNULL(ev.ClosedRetired, 0)
FROM cal LEFT JOIN ev ON ev.[Day] = cal.[Day]
OPTION (MAXRECURSION 0);
BEGIN TRAN;
DELETE FROM sidata.VulnLifecycleDaily;
INSERT sidata.VulnLifecycleDaily ([Day], Opened, Closed, Reopened, OpenAtEndOfDay)
SELECT [Day], Opened, Closed, Reopened, OpenAtEndOfDay FROM #lc;
-- #855 W9: the closes by reason, where the database carries the columns (the data sync adds them: Get-SIDataCiLifecycleColumnsSql)
IF COL_LENGTH('sidata.VulnLifecycleDaily', 'ClosedFixed') IS NOT NULL
    EXEC sp_executesql N'UPDATE d SET ClosedFixed = l.ClosedFixed, ClosedRetired = l.ClosedRetired, ClosedOther = l.ClosedOther FROM sidata.VulnLifecycleDaily AS d JOIN #lc AS l ON l.[Day] = d.[Day];';
COMMIT;
SELECT COUNT(*) FROM #lc;
'@
}

function Get-SIDataVulnLifecycleIncrementalSql {
    <#
        3.1.68 part 2 (RUN-WEIGHT-1): THE SAME DAYS AS Get-SIDataVulnLifecycleSql, worked out again only from the earliest day an
        event came in for since the last build -- the events are written once and never changed (vuln.VulnerabilityEvent, an
        identity key), so a day before the first new event's day cannot change. THE MARK: sidata.ViewState 'vuln-lifecycle' =
        'v1|<the highest EventId the last build read>'. From the day D = the earliest day of an event above the mark (no new event:
        the last day built -- today's row grows): the days D .. today are deleted and written again, each day's open total the
        day before D's total plus the running sum of the changes from D on, and the BASELINE of each source with an event in that
        window (its first Open event and that event's run, #292) read by the source's own first Open event (the same expressions
        as the full statement). A full build -- every day, as Get-SIDataVulnLifecycleSql -- when the mark is missing or not this
        version, when the mark is above the events (events were removed), when the table is empty, or with @Full = 1. Answers
        the days written; -1 without the close-loop.
        ClosedReportChanged: of the closes, those because the report asks something else now. THE START: sidata.ViewState
        'vuln-closed-report-changed' = the highest EventId that was in the days already built when this was first counted (0 on
        a new installation). Only events after it are counted apart, also in a full build, so a day somebody has seen keeps its figures.
    #>
    @'
SET XACT_ABORT ON;
IF OBJECT_ID('vuln.VulnerabilityEvent') IS NULL BEGIN SELECT -1; RETURN; END;
DECLARE @maxId bigint = (SELECT MAX(EventId) FROM vuln.VulnerabilityEvent);
IF @maxId IS NULL BEGIN SELECT 0; RETURN; END;
DECLARE @last date = CAST(SYSUTCDATETIME() AS date);
DECLARE @markV nvarchar(64) = CASE WHEN OBJECT_ID('sidata.ViewState') IS NOT NULL THEN (SELECT Value FROM sidata.ViewState WHERE Name = N'vuln-lifecycle') END;
DECLARE @markId bigint = CASE WHEN @markV LIKE N'v1|%' THEN TRY_CONVERT(bigint, SUBSTRING(@markV, 4, 40)) END;
DECLARE @from date = NULL;   -- NULL = every day (the full build)
IF ISNULL(CONVERT(int, @Full), 0) = 0 AND @markId IS NOT NULL AND @markId <= @maxId AND EXISTS (SELECT 1 FROM sidata.VulnLifecycleDaily)
BEGIN
    DECLARE @built date = (SELECT MAX([Day]) FROM sidata.VulnLifecycleDaily);
    SET @from = (SELECT CAST(MIN([At]) AS date) FROM vuln.VulnerabilityEvent WHERE EventId > @markId);
    IF @from IS NULL OR @from > @built SET @from = @built;
END
DECLARE @first date = ISNULL(@from, (SELECT CAST(MIN([At]) AS date) FROM vuln.VulnerabilityEvent));
DECLARE @fromAt datetime2(0) = CAST(@first AS datetime2(0));
-- from which event on a close because of a changed report is counted apart (written once, below)
DECLARE @rcFrom bigint = CASE WHEN OBJECT_ID('sidata.ViewState') IS NOT NULL THEN (SELECT TRY_CONVERT(bigint, Value) FROM sidata.ViewState WHERE Name = N'vuln-closed-report-changed') END;
DECLARE @rcNew bit = CASE WHEN @rcFrom IS NULL THEN 1 ELSE 0 END;
IF @rcFrom IS NULL
    SET @rcFrom = CASE WHEN NOT EXISTS (SELECT 1 FROM sidata.VulnLifecycleDaily) THEN 0 WHEN @markId <= @maxId THEN @markId
                       ELSE ISNULL((SELECT MAX(EventId) FROM vuln.VulnerabilityEvent WHERE [At] < DATEADD(day, 1, (SELECT CAST(MAX([Day]) AS datetime2(0)) FROM sidata.VulnLifecycleDaily))), 0) END;
-- the open total at the end of the day before the window (0 for the full build: the running sum starts at the first event)
DECLARE @open0 int = CASE WHEN @from IS NULL THEN 0 ELSE ISNULL((SELECT TOP (1) d.OpenAtEndOfDay FROM sidata.VulnLifecycleDaily AS d WHERE d.[Day] < @from ORDER BY d.[Day] DESC), 0) END;
CREATE TABLE #src (Source nvarchar(60) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
IF @from IS NULL INSERT #src (Source) SELECT DISTINCT i.Source FROM vuln.VulnerabilityItem AS i;
ELSE INSERT #src (Source) SELECT DISTINCT i.Source FROM vuln.VulnerabilityEvent AS e JOIN vuln.VulnerabilityItem AS i ON i.SysId = e.SysId WHERE e.[At] >= @fromAt;
CREATE TABLE #lc ([Day] date PRIMARY KEY, Opened int, Closed int, Reopened int, OpenAtEndOfDay int, ClosedFixed int, ClosedRetired int, ClosedOther int, ClosedReportChanged int);
WITH firstopen AS (
    -- #292 THE BASELINE (as the full statement): each source's first Open event -- read per source of the window, by its own
    -- first Open event (the same MIN as GROUP BY i.Source over every event)
    SELECT s.Source, x.FirstAt
    FROM #src AS s
    CROSS APPLY (SELECT MIN(e.[At]) AS FirstAt FROM vuln.VulnerabilityEvent AS e JOIN vuln.VulnerabilityItem AS i ON i.SysId = e.SysId WHERE i.Source = s.Source AND e.Action = 'Open') AS x
    WHERE x.FirstAt IS NOT NULL
), baseline AS (
    SELECT f.Source, f.FirstAt,
           (SELECT TOP (1) e2.RunId FROM vuln.VulnerabilityEvent AS e2 JOIN vuln.VulnerabilityItem AS i2 ON i2.SysId = e2.SysId
             WHERE i2.Source = f.Source AND e2.Action = 'Open' AND e2.[At] = f.FirstAt) AS RunId
    FROM firstopen AS f
), ev AS (
    SELECT CAST(e.[At] AS date) AS [Day],
           SUM(CASE WHEN e.Action = 'Open'
                     AND NOT (b.Source IS NOT NULL AND ((b.RunId IS NOT NULL AND e.RunId = b.RunId)
                                                     OR (b.RunId IS NULL AND CAST(e.[At] AS date) = CAST(b.FirstAt AS date))))
                    THEN 1 ELSE 0 END) AS Opened,
           SUM(CASE WHEN e.Action IN ('Close', 'EngineerClose') THEN 1 ELSE 0 END) AS Closed,
           SUM(CASE WHEN e.Action IN ('Close', 'EngineerClose') AND LEFT(ISNULL(e.Reason, N''), CHARINDEX(N':', ISNULL(e.Reason, N'') + N':') - 1) = N'Remediated' THEN 1 ELSE 0 END) AS ClosedFixed,
           SUM(CASE WHEN e.Action IN ('Close', 'EngineerClose') AND LEFT(ISNULL(e.Reason, N''), CHARINDEX(N':', ISNULL(e.Reason, N'') + N':') - 1) = N'AssetRetired' THEN 1 ELSE 0 END) AS ClosedRetired,
           SUM(CASE WHEN e.Action = 'Close' AND e.EventId > @rcFrom AND LEFT(ISNULL(e.Reason, N''), CHARINDEX(N':', ISNULL(e.Reason, N'') + N':') - 1) = N'Report changed' THEN 1 ELSE 0 END) AS ClosedReportChanged,
           SUM(CASE WHEN e.Action = 'Reopen' THEN 1 ELSE 0 END) AS Reopened,
           SUM(CASE WHEN e.ToState = 'Open' AND ISNULL(e.FromState, '') <> 'Open' THEN 1
                    WHEN e.FromState = 'Open' AND ISNULL(e.ToState, '') <> 'Open' THEN -1 ELSE 0 END) AS Delta
    FROM vuln.VulnerabilityEvent AS e
    LEFT JOIN vuln.VulnerabilityItem AS i ON i.SysId = e.SysId
    LEFT JOIN baseline AS b ON b.Source = i.Source
    WHERE e.[At] >= @fromAt
    GROUP BY CAST(e.[At] AS date)
), cal AS (
    SELECT @first AS [Day] UNION ALL SELECT DATEADD(day, 1, [Day]) FROM cal WHERE [Day] < @last
)
INSERT #lc ([Day], Opened, Closed, Reopened, OpenAtEndOfDay, ClosedFixed, ClosedRetired, ClosedOther, ClosedReportChanged)
SELECT cal.[Day], ISNULL(ev.Opened, 0), ISNULL(ev.Closed, 0), ISNULL(ev.Reopened, 0),
       @open0 + SUM(ISNULL(ev.Delta, 0)) OVER (ORDER BY cal.[Day] ROWS UNBOUNDED PRECEDING),
       ISNULL(ev.ClosedFixed, 0), ISNULL(ev.ClosedRetired, 0), ISNULL(ev.Closed, 0) - ISNULL(ev.ClosedFixed, 0) - ISNULL(ev.ClosedRetired, 0), ISNULL(ev.ClosedReportChanged, 0)
FROM cal LEFT JOIN ev ON ev.[Day] = cal.[Day]
OPTION (MAXRECURSION 0);
BEGIN TRAN;
IF @from IS NULL DELETE FROM sidata.VulnLifecycleDaily;
ELSE DELETE FROM sidata.VulnLifecycleDaily WHERE [Day] >= @from;
INSERT sidata.VulnLifecycleDaily ([Day], Opened, Closed, Reopened, OpenAtEndOfDay)
SELECT [Day], Opened, Closed, Reopened, OpenAtEndOfDay FROM #lc;
IF COL_LENGTH('sidata.VulnLifecycleDaily', 'ClosedFixed') IS NOT NULL
    EXEC sp_executesql N'UPDATE d SET ClosedFixed = l.ClosedFixed, ClosedRetired = l.ClosedRetired, ClosedOther = l.ClosedOther FROM sidata.VulnLifecycleDaily AS d JOIN #lc AS l ON l.[Day] = d.[Day];';
IF COL_LENGTH('sidata.VulnLifecycleDaily', 'ClosedReportChanged') IS NOT NULL
BEGIN
    EXEC sp_executesql N'UPDATE d SET ClosedReportChanged = l.ClosedReportChanged FROM sidata.VulnLifecycleDaily AS d JOIN #lc AS l ON l.[Day] = d.[Day];';
    IF @rcNew = 1 AND OBJECT_ID('sidata.ViewState') IS NOT NULL INSERT sidata.ViewState (Name, Value) VALUES (N'vuln-closed-report-changed', CONVERT(nvarchar(20), @rcFrom));
END
IF OBJECT_ID('sidata.ViewState') IS NOT NULL
BEGIN
    UPDATE sidata.ViewState SET Value = CONCAT(N'v1|', @maxId), UpdatedAt = SYSUTCDATETIME() WHERE Name = N'vuln-lifecycle';
    IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (N'vuln-lifecycle', CONCAT(N'v1|', @maxId));
END
COMMIT;
SELECT COUNT(*) FROM #lc;
'@
}

# ------------------------------------------------------------------------------------------------------------------
#  THE COLLECTION VIEWS' DATA (#241): columns derived from DetailJson + the per-collection aggregate (sidata.FindingFacet)
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataViewsSchemaCheckSql {
    <# 1 when the database carries the collection views' columns and aggregate table (si-data-schema.sql, #241), else 0. #>
    "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'RiskRating') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'HasExploit') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'DerivedAt') IS NOT NULL AND OBJECT_ID('sidata.FindingFacet') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataUnderivedSql {
    <#
        Complete collections whose views' data is not computed yet -- new loads and, once, every collection loaded earlier.
        Newest first. -Services (the database carries the Services view's tables, #255): also every collection whose
        service membership is not computed yet, so an install extended later derives its older collections once.
    #>
    param([switch]$Services)
    # #717: never a collection whose finding rows the retention removed (its aggregates are what is left of it)
    # #1226: never a collection that is not trusted, nor one never built beside a newer trusted one (Get-SIDataBuildFilter)
    $live = (Get-SIDataLiveFilter) + (Get-SIDataBuildFilter)
    if ($Services) { return "SELECT CollectionId, CollectionTime FROM sidata.Collection WHERE Status = 'Complete' AND (DerivedAt IS NULL OR ServicesDerivedAt IS NULL)$live ORDER BY CollectionTime DESC" }
    "SELECT CollectionId, CollectionTime FROM sidata.Collection WHERE Status = 'Complete' AND DerivedAt IS NULL$live ORDER BY CollectionTime DESC"
}

function Get-SIDataFindingBoundsSql {
    "SELECT MIN(FindingId) AS Lo, MAX(FindingId) AS Hi FROM sidata.Finding WHERE CollectionId = @CollectionId"
}

# #830 / #834 THE RISK ANALYSIS ROW'S VALUES THE READERS READ ON EVERY FINDING, stored once at derive time (si-data-schema.sql
# "RaRowAssetId ..."): column -> the row's fields, in the order the readers coalesce them; Kind 'value' = the value as text (a
# list or an object as its JSON text), 'fill' = 1 when the field is not empty or blank (data quality's fill rule). The readers
# (SI-VulnDesired.ps1, SI-DataQuality.ps1) name the same columns; SIv3-SqlOnlyReaders.Tests.ps1 keeps the three in step.
$script:SIDataRowColumns = [ordered]@{
    RaRowAssetId                = @{ Kind = 'value'; Fields = @('AssetId') }
    RaRowSolutionVersion        = @{ Kind = 'value'; Fields = @('SolutionVersion') }
    RaRowCriticalityTier        = @{ Kind = 'value'; Fields = @('CriticalityTier') }
    RaRowSiComponent            = @{ Kind = 'value'; Fields = @('si_component') }
    RaScopeRiskRating           = @{ Kind = 'value'; Fields = @('RiskRating', 'si_risk_rating') }
    RaScopeCategory             = @{ Kind = 'value'; Fields = @('si_category', 'Category') }
    RaScopeSubcategory          = @{ Kind = 'value'; Fields = @('si_subcategory', 'SubCategory', 'Subcategory') }
    RaScopeClass                = @{ Kind = 'value'; Fields = @('si_class', 'AssetClass') }
    RaScopeComponent            = @{ Kind = 'value'; Fields = @('si_component', 'Component') }
    RaScopePatchCycle           = @{ Kind = 'value'; Fields = @('si_patch_cycle') }
    RaScopeOsFamily             = @{ Kind = 'value'; Fields = @('si_os_family') }
    RaScopeSubCi                = @{ Kind = 'value'; Fields = @('si_servicenow_subci') }
    # #1403 the product list kept up to its column (a longer list was NULL: the scope rule then never matched); the reader reads a
    # list that fills the column in full from the document (SI-VulnDesired.ps1)
    RaScopeAffectedProduct      = @{ Kind = 'value'; Fields = @('si_affected_product'); Full = 4000 }
    RaFillRiskFactorProbability = @{ Kind = 'fill'; Fields = @('RiskFactor_Probability_Detailed') }
    RaFillRiskFactorConsequence = @{ Kind = 'fill'; Fields = @('RiskFactor_Consequence_Detailed') }
}

function Get-SIDataRowColumnExpr {
    <#
        PURE. The SQL that fills one row column from -Json (an expression of the row's JSON text), exactly the readers' former
        per-finding read: one field = COALESCE(JSON_VALUE, JSON_QUERY); several = the first that is not empty (the readers'
        coalesce, which skips empty text); 'fill' = 1 when the value trimmed of white space is not empty, else 0.
    #>
    param([Parameter(Mandatory)][string]$Column, [string]$Json = 'f.DetailJson',
          # read from the row's ONE parse (Get-SIDataRowFieldsApply, alias rj) instead of one JSON_VALUE / JSON_QUERY per field --
          # the same value: the scalar as text (NULL past 4,000 characters, as JSON_VALUE), else the list or object as JSON text
          [switch]$Parsed)
    $c = $script:SIDataRowColumns[$Column]; if (-not $c) { throw ("not a row column: '{0}'" -f $Column) }
    $one = if ($Parsed) { { param([string]$fld) $n = (Get-SIDataRowFieldList).IndexOf($fld); "COALESCE(CASE WHEN LEN(rj.[v$n]) <= 4000 THEN rj.[v$n] END, rj.[j$n])" } }
           else { { param([string]$fld) "COALESCE(JSON_VALUE($Json, N'$.$fld'), JSON_QUERY($Json, N'$.$fld'))" } }
    if ($c.Kind -eq 'fill') { return ("CASE WHEN LEN(TRIM(CHAR(9) + CHAR(10) + CHAR(13) + CHAR(32) FROM COALESCE({0}, N''))) > 0 THEN 1 ELSE 0 END" -f (& $one $c.Fields[0])) }
    if ($c.Contains('Full') -and $c.Fields.Count -eq 1) {
        $n0 = (Get-SIDataRowFieldList).IndexOf($c.Fields[0])
        if ($Parsed) { return ("COALESCE(LEFT(rj.[v{0}], {1}), rj.[j{0}])" -f $n0, [int]$c.Full) }
        return ("COALESCE(LEFT({0}, {1}), JSON_QUERY({2}, N'$.{3}'))" -f (Get-SIDataFullTextSql -Key $c.Fields[0] -Json $Json), [int]$c.Full, $Json, $c.Fields[0])
    }
    if ($c.Fields.Count -eq 1) { return (& $one $c.Fields[0]) }
    'COALESCE(' + ((@($c.Fields | ForEach-Object { "NULLIF($(& $one $_), N'')" })) -join ', ') + ')'
}

function Get-SIDataRowFieldList {
    <# PURE. Every field the row columns read, once each, in a fixed order (the place names its parsed column). #>
    $flds = New-Object System.Collections.Generic.List[string]
    foreach ($c in $script:SIDataRowColumns.Values) { foreach ($x in $c.Fields) { if (-not $flds.Contains($x)) { $flds.Add($x) } } }
    , $flds
}

function Get-SIDataRowFieldsApply {
    <#
        PURE. #834 the row's fields the row columns read, parsed ONCE per finding: OUTER APPLY OPENJSON ... WITH -- for each
        field its scalar text (v_<field>) and its list or object (j_<field>, AS JSON). Measured at 20,000 findings: one
        JSON_VALUE + JSON_QUERY per column parsed every row ~30 times more and took the derive from 16.3 to 39.7 s.
    #>
    $flds = Get-SIDataRowFieldList
    # the columns by the field's place (v<n> / j<n>): two fields may differ only in case (SubCategory, Subcategory), and SQL names do not
    $w = @(for ($i = 0; $i -lt $flds.Count; $i++) { $x = $flds[$i]; "[v$i] nvarchar(max) N'$.$x'"; "[j$i] nvarchar(max) N'$.$x' AS JSON" }) -join ', '
    "OUTER APPLY OPENJSON(CASE WHEN ISJSON(f.DetailJson) = 1 THEN f.DetailJson END) WITH ($w) AS rj"
}

function Get-SIDataRowColumnsSql {
    <#
        2026-10-25 ONLY the row values ($script:SIDataRowColumns) of one FindingId range: exactly the derive's expressions over
        exactly the derive's rows (ISJSON = 1), so a collection filled here holds what the derive would have written. The
        vulnerability step runs BEFORE the data sync and reads the row values typed (set-based, Test-SIVulnSetBasedReady); it
        fills them here first (Invoke-SIDataRowColumnsFill). -Carried: only the rows the data sync carried in (CarriedFrom),
        for a collection whose own rows were filled that way (Invoke-SIDataDeriveCollection). Idempotent.
    #>
    param([switch]$Carried, [switch]$NoCount,
          # #1318 SI_Data_ParseAtInsert = on: the rows Risk Analysis typed when it stored them with exactly the CURRENT
          # statement (this fingerprint, which carries these row values) are left alone (Get-SIDataParseAtInsertSkipFilter)
          [string]$SkipPrint = '')
    $set = @(foreach ($rc in $script:SIDataRowColumns.Keys) { '    {0} = {1}' -f $rc, (Get-SIDataRowColumnExpr -Column $rc -Parsed) }) -join ",`r`n"
    $only = if ($Carried) { ' AND f.CarriedFrom IS NOT NULL' } else { '' }
    if ($SkipPrint) { $only += (Get-SIDataParseAtInsertSkipFilter -Print $SkipPrint) }
    $count = if ($NoCount) { '' } else { "`r`nSELECT @@ROWCOUNT;" }
    "UPDATE f SET`r`n$set`r`nFROM sidata.Finding AS f`r`n$(Get-SIDataRowFieldsApply)`r`nWHERE f.CollectionId = @CollectionId AND f.FindingId > @After AND f.FindingId <= @Upto AND ISJSON(f.DetailJson) = 1$only;$count"
}

function Get-SIDataDeriveFindingSql {
    <#
        One FindingId range of one collection: the views' columns from DetailJson (the whole Log Analytics row). A value
        Log Analytics stored as an array is read as its items. Lists are stored ';'-separated without padding, so a
        token filter matches ';' + list + ';'. Re-running a range writes the same values (idempotent).
        -Services (#255): also the CMDB service the row carried (cmdbId / cmdbName), only when the database has those columns.
        -Fix (#590): also the finding's fix -- how to fix it, the recommended security update and its id, the affected
        software (si_fix_remediation / si_fix_recommended_update / si_fix_recommended_update_id / si_affected_software),
        only when the database has those columns (Get-SIDataFixSchemaCheckSql).
        -Category (#834): also the Risk Analysis row's Category (RaCategory) -- exactly the expression the Domain -> Category
        pairs read (Get-SIDataDomainCategorySql), so the pairs come from a narrow index, never every finding's JSON again.
    #>
    param([switch]$Services, [switch]$Fix, [switch]$Category,
          # #830 / #834 also the row values the readers read on every finding ($script:SIDataRowColumns)
          [switch]$RowColumns,
          # 2026-10-25 the collection's own rows already carry the row values (the vulnerability step filled them, RaRowsAt):
          # only the rows the data sync carried in get them here (Get-SIDataRowColumnsSql -Carried)
          [switch]$CarriedRowColumns)
    $svc = ''
    if ($Services) {
        $svc = ",`r`n    CmdbId            = LEFT(NULLIF(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '$.cmdbId'))), N''), 256)," +
               "`r`n    CmdbName          = LEFT(NULLIF(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '$.cmdbName'))), N''), 400)"
    }
    if ($Fix) {
        $svc += ",`r`n    FixRemediation         = LEFT(NULLIF(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '$.si_fix_remediation'))), N''), 4000)," +
                "`r`n    FixRecommendedUpdate   = LEFT(NULLIF(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '$.si_fix_recommended_update'))), N''), 1000)," +
                "`r`n    FixRecommendedUpdateId = LEFT(NULLIF(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '$.si_fix_recommended_update_id'))), N''), 1000)," +
                "`r`n    AffectedSoftware       = LEFT(NULLIF(LTRIM(RTRIM(" + (Get-SIDataFullTextSql -Key 'si_affected_software') + ")), N''), 2000)"
    }
    if ($Category) { $svc += ",`r`n    RaCategory        = LEFT(JSON_VALUE(f.DetailJson, '$.Category'), 128)" }
    if ($RowColumns) { foreach ($rc in $script:SIDataRowColumns.Keys) { $svc += (",`r`n    {0} = {1}" -f $rc, (Get-SIDataRowColumnExpr -Column $rc -Parsed)) } }
    $apply = if ($RowColumns) { "`r`n" + (Get-SIDataRowFieldsApply) } else { '' }
    # #1323 (two queue workers deadlocked in Risk Analysis' insert, 2026-11-23): with -IdTable the rows are reached from the
    # ids the same transaction just wrote -- a nested loop over the id table, each row by its clustered key (CollectionId,
    # FindingId). Reached by a scan of the collection instead (the plan the optimizer chose for a small id table), the
    # update asked for every row of the collection, so it waited on the rows another worker had just inserted and not yet
    # committed, while that worker waited on this one's: a deadlock. By the key only, each transaction reads only its own rows.
    # #1498 (four queue workers deadlocked again at 100,000 rows, 2026-11-28 -- the graphs: each batch held X on its own new keys
    # and waited U on the OTHER worker's keys and on shared PAGES, the two writers' new rows being interleaved on the same pages):
    # 3.1.58: NO ROWLOCK -- sidata.Finding carries the columnstore index NCCI_Finding_Load (row/page locks off), so SQL refuses a ROW granularity hint on it ("locking at the specified granularity is inhibited": every RA Detailed report failed on 3.1.57). FORCESEEK on BOTH key columns = by the full clustered key (a plain FORCESEEK was met by a seek on CollectionId alone -- the whole collection' range, the graphs at the first fix), never a
    # range. Each transaction then locks only its own rows.
    $from = if ($IdTable) { "FROM $IdTable AS fid INNER LOOP JOIN sidata.Finding AS f WITH (FORCESEEK (PK_Finding (CollectionId, FindingId))) ON f.CollectionId = CONVERT(int, @CollectionId) AND f.FindingId = fid.id" } else { 'FROM sidata.Finding AS f' }
    $tail = if ($CarriedRowColumns -and -not $RowColumns) { "DECLARE @n int = @@ROWCOUNT;`r`n" + (Get-SIDataRowColumnsSql -Carried -NoCount) + "`r`nSELECT @n;" } else { 'SELECT @@ROWCOUNT;' }
    (@'
UPDATE f SET
    RiskScoreWeighted = TRY_CONVERT(float, JSON_VALUE(f.DetailJson, '$.RiskScoreTotal_Weighted')),
    RiskRating        = LEFT(NULLIF(LTRIM(RTRIM(JSON_VALUE(f.DetailJson, '$.RiskRating'))), N''), 16),
    MitreTactics      = LEFT(NULLIF(REPLACE(REPLACE(REPLACE(REPLACE(COALESCE(JSON_VALUE(f.DetailJson, '$.MITRE_Tactics'),
                            REPLACE(REPLACE(REPLACE(REPLACE(JSON_QUERY(f.DetailJson, '$.MITRE_Tactics'), N'","', N';'), N'[', N''), N']', N''), N'"', N'')),
                            N', ', N';'), N',', N';'), N'; ', N';'), N' ;', N';'), N''), 1000),
    MitreTechniques   = LEFT(NULLIF(REPLACE(REPLACE(REPLACE(REPLACE(COALESCE(JSON_VALUE(f.DetailJson, '$.MITRE_Techniques'),
                            REPLACE(REPLACE(REPLACE(REPLACE(JSON_QUERY(f.DetailJson, '$.MITRE_Techniques'), N'","', N';'), N'[', N''), N']', N''), N'"', N'')),
                            N', ', N';'), N',', N';'), N'; ', N';'), N' ;', N';'), N''), 2000),
    ComplianceTags    = LEFT(NULLIF(REPLACE(REPLACE(COALESCE(JSON_VALUE(f.DetailJson, '$.ComplianceTags'),
                            REPLACE(REPLACE(REPLACE(REPLACE(JSON_QUERY(f.DetailJson, '$.ComplianceTags'), N'","', N';'), N'[', N''), N']', N''), N'"', N'')),
                            N'; ', N';'), N' ;', N';'), N''), 2000),
    Cvss              = COALESCE(TRY_CONVERT(float, JSON_VALUE(f.DetailJson, '$.MaxCvssScore')),
                                 CASE WHEN f.Cve IS NOT NULL THEN TRY_CONVERT(float, JSON_VALUE(f.DetailJson, '$.Impact')) END),
    HasExploit        = CASE LOWER(JSON_VALUE(f.DetailJson, '$.HasExploit')) WHEN 'true' THEN 1 WHEN '1' THEN 1 WHEN 'false' THEN 0 WHEN '0' THEN 0 END{0}
FROM sidata.Finding AS f{1}
WHERE f.CollectionId = @CollectionId AND f.FindingId > @After AND f.FindingId <= @Upto AND ISJSON(f.DetailJson) = 1;
{2}
'@).Replace('{0}', $svc).Replace('{1}', $apply).Replace('{2}', $tail)
}

# ---- #1273 THE DERIVE READS EACH FINDING'S ROW ONCE -------------------------------------------------------------------
#  Measured at a large install (1,565,118 findings in one collection): the derive above parsed every finding's DetailJson
#  once per JSON_VALUE / JSON_QUERY (about twenty times a row), the risk score's parts read the row again in a pass of
#  their own (Get-SIDataRiskPartsSql), and the facet counts and their counted twin read it again for the component, the
#  fix and an ISJSON check (Get-SIDataFacetFactsSql) -- four reads of every row's large JSON text from disk, ~35 parses.
#  Get-SIDataDeriveTypedSql writes the SAME columns with the SAME expressions from ONE OPENJSON of the row, in the same
#  statement as the risk score's parts, and stores what the facets still took from the JSON (DetailIsJson, ViewComponent),
#  so the facets read typed columns only (Get-SIDataFacetFactsSql -Typed). A JSON_VALUE is read from the parsed scalar as
#  JSON_VALUE gives it (NULL past 4,000 characters), a JSON_QUERY from the same field read AS JSON. Rows whose DetailJson
#  is not JSON are not touched by the derive columns (as before) -- a second statement of the same range gives them only
#  their risk score's parts (as the parts' pass did: none, both sides worked out) and the two new columns, finding them by
#  what the first one wrote (never by reading DetailJson). SIv3-DeriveTyped.Tests.ps1 proves every column of every row
#  equal to the statements above on a real SQL Server.

function Get-SIDataDeriveTypedFields {
    <# PURE. The fields the one-parse derive reads: the row columns' fields first, in their order (so their parsed columns
       keep their place, Get-SIDataRowColumnExpr -Parsed), then the rest once each. Json = also read AS JSON (JSON_QUERY). #>
    param([switch]$Services, [switch]$Fix, [switch]$Category, [switch]$RiskParts)
    $list = New-Object System.Collections.Generic.List[string]
    $json = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($x in (Get-SIDataRowFieldList)) { $list.Add($x); [void]$json.Add($x) }
    $add = { param([string]$f, [bool]$j) if (-not $list.Contains($f)) { $list.Add($f) }; if ($j) { [void]$json.Add($f) } }
    foreach ($f in 'RiskScoreTotal_Weighted', 'RiskRating', 'MaxCvssScore', 'Impact', 'HasExploit', 'si_component') { & $add $f $false }
    foreach ($f in 'MITRE_Tactics', 'MITRE_Techniques', 'ComplianceTags') { & $add $f $true }
    if ($Services) { foreach ($f in 'cmdbId', 'cmdbName') { & $add $f $false } }
    if ($Fix) { foreach ($f in 'si_fix_remediation', 'si_fix_recommended_update', 'si_fix_recommended_update_id', 'si_affected_software') { & $add $f $false } }
    if ($Category) { & $add 'Category' $false }
    if ($RiskParts) {
        foreach ($f in 'RiskConsequenceBase', 'RiskConsequenceScore', 'RiskFactor_Consequence', 'RiskFactor_Consequence_Impacts', 'RiskFactor_Consequence_Detailed',
                       'RiskProbabilityBase', 'RiskProbabilityScore', 'RiskFactor_Probability', 'RiskFactor_Probability_Impacts', 'RiskFactor_Probability_Detailed',
                       'RiskScore_Weight_Factor', 'RiskScore_Weight_Detailed') { & $add $f $false }
    }
    [pscustomobject]@{ Fields = $list; Json = $json }
}

function Get-SIDataDeriveTypedSql {
    <#
        One FindingId range of one collection: EVERY typed column the derive writes, from ONE parse of the row (see above).
        The same switches as Get-SIDataDeriveFindingSql, plus -RiskParts (the database has the risk score's parts columns:
        they are written in the same statement, for every row of the range, exactly as Get-SIDataRiskPartsSql). Also writes
        DetailIsJson and ViewComponent on every row of the range. Answers the rows whose DetailJson is JSON (what the derive
        answered). Idempotent.
    #>
    param([switch]$Services, [switch]$Fix, [switch]$Category, [switch]$RowColumns, [switch]$CarriedRowColumns, [switch]$RiskParts,
          # #1318 PARSE AT INSERT -- the SAME statement, applied elsewhere (never a second copy of the mapping):
          #   -RowFilter  the rows it works on instead of the FindingId range (Risk Analysis' insert: the rows it just inserted)
          #   -Mark       also writes sidata.Finding.TypedOnInsert = this mask on every row it touches (Get-SIDataTypedMask)
          #   -NoAnswer   no "SELECT @n;" at the end (the statement is part of a larger batch; @n holds the JSON rows)
          #   -ColumnsOnly  answers the names of the columns the statement writes, in its order (the shadow compare)
          [string]$RowFilter = 'f.CollectionId = @CollectionId AND f.FindingId > @After AND f.FindingId <= @Upto',
          #   -MarkPrint  with -Mark: also TypedStatement = this fingerprint (Get-SIDataTypedFingerprint: the EXACT statement)
          #   -SkipPrint  leaves alone ONLY the rows whose TypedStatement is this fingerprint (the current statement's)
          [int]$Mark = 0, [string]$MarkPrint = '', [string]$SkipPrint = '', [switch]$NoAnswer, [switch]$ColumnsOnly,
          #   -IdTable  (with -RowFilter) the rows are reached FROM this id table, one key seek each (Risk Analysis' insert, #1323
          #             deadlock): the statement then never reads -- so never waits on -- a row another writer holds
          [ValidatePattern('^(@\w+)?$')][string]$IdTable = '')
    $fl = Get-SIDataDeriveTypedFields -Services:$Services -Fix:$Fix -Category:$Category -RiskParts:$RiskParts
    $flds = $fl.Fields
    $at = { param([string]$f) $i = $flds.IndexOf($f); if ($i -lt 0) { throw ("not a derive field: '{0}'" -f $f) }; $i }
    # THE PARSE, ONCE PER ROW, made in the OPENJSON's own argument (evaluated once per row -- an expression of an APPLY
    # that the SET list names many times is worked out again at each use: measured, an ISJSON there doubled the statement's
    # time). rj = the row when it is a JSON OBJECT; ra = the row when it is any other JSON (an array): JSON_VALUE /
    # JSON_QUERY (f.DetailJson, '$.x') of an array row are NULL, so the derive columns read rj only; the row values and
    # the risk score's parts read OPENJSON's own answer for any JSON, as their own statements did (rj, else ra).
    $jv = { param([string]$f) "CASE WHEN DATALENGTH(rj.[v$(& $at $f)]) <= 8000 THEN rj.[v$(& $at $f)] END" }
    $jq = { param([string]$f) "rj.[j$(& $at $f)]" }
    $raw = { param([string]$f) "COALESCE(rj.[v$(& $at $f)], ra.[v$(& $at $f)])" }
    $list = {
        param([string]$f, [int]$n, [switch]$Tags)
        $inner = "COALESCE($(& $jv $f),`r`n                            REPLACE(REPLACE(REPLACE(REPLACE($(& $jq $f), N'`",`"', N';'), N'[', N''), N']', N''), N'`"', N''))"
        if ($Tags) { return "LEFT(NULLIF(REPLACE(REPLACE($inner,`r`n                            N'; ', N';'), N' ;', N';'), N''), $n)" }
        "LEFT(NULLIF(REPLACE(REPLACE(REPLACE(REPLACE($inner,`r`n                            N', ', N';'), N',', N';'), N'; ', N';'), N' ;', N';'), N''), $n)"
    }
    $trim = { param([string]$f, [int]$n) "LEFT(NULLIF(LTRIM(RTRIM($(& $jv $f))), N''), $n)" }
    $set = New-Object System.Collections.Generic.List[string]
    $names = New-Object System.Collections.Generic.List[string]
    $add = { param([string]$c, [string]$e) $set.Add(('    {0} = {1}' -f $c, $e)); $names.Add($c) }
    & $add 'RiskScoreWeighted' "TRY_CONVERT(float, $(& $jv 'RiskScoreTotal_Weighted'))"
    & $add 'RiskRating' (& $trim 'RiskRating' 16)
    & $add 'MitreTactics' (& $list 'MITRE_Tactics' 1000)
    & $add 'MitreTechniques' (& $list 'MITRE_Techniques' 2000)
    & $add 'ComplianceTags' (& $list 'ComplianceTags' 2000 -Tags)
    & $add 'Cvss' "COALESCE(TRY_CONVERT(float, $(& $jv 'MaxCvssScore')),`r`n                 CASE WHEN f.Cve IS NOT NULL THEN TRY_CONVERT(float, $(& $jv 'Impact')) END)"
    & $add 'HasExploit' "CASE LOWER($(& $jv 'HasExploit')) WHEN 'true' THEN 1 WHEN '1' THEN 1 WHEN 'false' THEN 0 WHEN '0' THEN 0 END"
    if ($Services) { & $add 'CmdbId' (& $trim 'cmdbId' 256); & $add 'CmdbName' (& $trim 'cmdbName' 400) }
    if ($Fix) {
        & $add 'FixRemediation' (& $trim 'si_fix_remediation' 4000)
        & $add 'FixRecommendedUpdate' (& $trim 'si_fix_recommended_update' 1000)
        & $add 'FixRecommendedUpdateId' (& $trim 'si_fix_recommended_update_id' 1000)
        # #1403 the WHOLE text cut to the column (a longer one was left NULL: the readers then read it in full from the document)
        & $add 'AffectedSoftware' ("LEFT(NULLIF(LTRIM(RTRIM(rj.[v$(& $at 'si_affected_software')])), N''), 2000)")
    }
    if ($Category) { & $add 'RaCategory' "LEFT($(& $jv 'Category'), 128)" }
    if ($RowColumns) {
        foreach ($rc in $script:SIDataRowColumns.Keys) {
            # the row values' own expression over OPENJSON's answer for any JSON (rj, else ra)
            $e = [regex]::Replace((Get-SIDataRowColumnExpr -Column $rc -Parsed), 'rj\.\[([vj]\d+)\]', 'COALESCE(rj.[$1], ra.[$1])')
            & $add $rc $e
        }
    }
    & $add 'DetailIsJson' '1'
    & $add 'ViewComponent' (& $trim 'si_component' 64)
    $parts = ''; $partsNone = ''
    if ($RiskParts) {
        & $add 'RiskAssetSide' 'p.ASide'
        & $add 'RiskAssetPoints' 'p.APoints'
        & $add 'RiskAssetBase' 'CASE WHEN p.ABase IS NOT NULL THEN p.ABase WHEN p.ASide IS NOT NULL THEN p.ASide - ISNULL(p.APoints, 0) END'
        & $add 'RiskAssetDerived' 'CASE WHEN p.ABase IS NOT NULL THEN 0 ELSE 1 END'
        & $add 'RiskAssetFactors' "(SELECT CASE WHEN DATALENGTH(x.v) > 0 THEN x.v END FROM (SELECT CASE WHEN p.ABase IS NOT NULL THEN $(& $raw 'RiskFactor_Consequence_Impacts') ELSE $(& $raw 'RiskFactor_Consequence_Detailed') END AS v) AS x)"
        & $add 'RiskVulnSide' 'p.VSide'
        & $add 'RiskVulnPoints' 'p.VPoints'
        & $add 'RiskVulnBase' 'CASE WHEN p.VBase IS NOT NULL THEN p.VBase WHEN p.VSide IS NOT NULL THEN p.VSide - ISNULL(p.VPoints, 0) END'
        & $add 'RiskVulnDerived' 'CASE WHEN p.VBase IS NOT NULL THEN 0 ELSE 1 END'
        & $add 'RiskVulnFactors' "(SELECT CASE WHEN DATALENGTH(x.v) > 0 THEN x.v END FROM (SELECT CASE WHEN p.VBase IS NOT NULL THEN $(& $raw 'RiskFactor_Probability_Impacts') ELSE $(& $raw 'RiskFactor_Probability_Detailed') END AS v) AS x)"
        & $add 'RiskWeightPct' 'p.Weight'
        & $add 'RiskWeightBy' "CASE WHEN DATALENGTH($(& $raw 'RiskScore_Weight_Detailed')) > 0 THEN LEFT($(& $raw 'RiskScore_Weight_Detailed'), 1000) END"
        $n = { param([string]$f) Get-SIDataRiskPartsNumberExpr -Text (& $raw $f) }
        $parts = "`r`nCROSS APPLY (SELECT $(& $n 'RiskConsequenceBase') AS ABase, $(& $n 'RiskConsequenceScore') AS ASide, $(& $n 'RiskFactor_Consequence') AS APoints,`r`n" +
                 "                    $(& $n 'RiskProbabilityBase') AS VBase, $(& $n 'RiskProbabilityScore') AS VSide, $(& $n 'RiskFactor_Probability') AS VPoints,`r`n" +
                 "                    $(& $n 'RiskScore_Weight_Factor') AS Weight) AS p"
        # a row that is not JSON: the parts' statement gave it no parts and both sides worked out (its OPENJSON was empty)
        $partsNone = ",`r`n    RiskAssetSide = NULL, RiskAssetPoints = NULL, RiskAssetBase = NULL, RiskAssetDerived = 1, RiskAssetFactors = NULL," +
                     "`r`n    RiskVulnSide = NULL, RiskVulnPoints = NULL, RiskVulnBase = NULL, RiskVulnDerived = 1, RiskVulnFactors = NULL, RiskWeightPct = NULL, RiskWeightBy = NULL"
    }
    if ($ColumnsOnly) { return , $names.ToArray() }
    # #1318 the marker and the skip (both empty by default: the data sync's statement is unchanged)
    $markSet = ''; $skip = ''
    if ($Mark -gt 0) {
        $set.Add(('    TypedOnInsert = {0}' -f [int]$Mark)); $markSet = (', TypedOnInsert = {0}' -f [int]$Mark)
        if ($MarkPrint) { $lit = ConvertTo-SIDataPrintLiteral $MarkPrint; $set.Add(('    TypedStatement = {0}' -f $lit)); $markSet += (', TypedStatement = {0}' -f $lit) }
    }
    if ($SkipPrint) { $skip = Get-SIDataParseAtInsertSkipFilter -Print $SkipPrint }
    $answer = if ($NoAnswer) { '' } else { 'SELECT @n;' }
    $w = @(for ($i = 0; $i -lt $flds.Count; $i++) {
        $x = $flds[$i]; "[v$i] nvarchar(max) N'$.$x'"
        if ($fl.Json.Contains($x)) { "[j$i] nvarchar(max) N'$.$x' AS JSON" }
    }) -join ', '
    $first = "SUBSTRING(f.DetailJson, PATINDEX(N'%[^' + CHAR(9) + CHAR(10) + CHAR(13) + CHAR(32) + N']%', f.DetailJson), 1)"
    # #1323 (two queue workers deadlocked in Risk Analysis' insert, 2026-11-23): with -IdTable the rows are reached from the
    # ids the same transaction just wrote -- a nested loop over the id table, each row by its clustered key (CollectionId,
    # FindingId). Reached by a scan of the collection instead (the plan the optimizer chose for a small id table), the
    # update asked for every row of the collection, so it waited on the rows another worker had just inserted and not yet
    # committed, while that worker waited on this one's: a deadlock. By the key only, each transaction reads only its own rows.
    # #1498 (four queue workers deadlocked again at 100,000 rows, 2026-11-28 -- the graphs: each batch held X on its own new keys
    # and waited U on the OTHER worker's keys and on shared PAGES, the two writers' new rows being interleaved on the same pages):
    # 3.1.58: NO ROWLOCK -- sidata.Finding carries the columnstore index NCCI_Finding_Load (row/page locks off), so SQL refuses a ROW granularity hint on it ("locking at the specified granularity is inhibited": every RA Detailed report failed on 3.1.57). FORCESEEK on BOTH key columns = by the full clustered key (a plain FORCESEEK was met by a seek on CollectionId alone -- the whole collection' range, the graphs at the first fix), never a
    # range. Each transaction then locks only its own rows.
    $from = if ($IdTable) { "FROM $IdTable AS fid INNER LOOP JOIN sidata.Finding AS f WITH (FORCESEEK (PK_Finding (CollectionId, FindingId))) ON f.CollectionId = CONVERT(int, @CollectionId) AND f.FindingId = fid.id" } else { 'FROM sidata.Finding AS f' }
    $tail = if ($CarriedRowColumns -and -not $RowColumns) { (Get-SIDataRowColumnsSql -Carried -NoCount) + "`r`n" } else { '' }
    # (1) the rows whose DetailJson is JSON (the old derive's rows): every column; (2) the others in the range: only what the
    # old statements wrote on them (the parts) and the two new columns -- found by what (1) wrote, never by reading DetailJson
    @"
SET NOCOUNT ON;
DECLARE @o TABLE (id bigint NOT NULL);
UPDATE f SET
$($set -join ",`r`n")
OUTPUT inserted.FindingId INTO @o (id)
$from
OUTER APPLY OPENJSON(CASE WHEN $first = N'{' THEN CASE WHEN ISJSON(f.DetailJson) = 1 THEN f.DetailJson END END) WITH ($w) AS rj
OUTER APPLY OPENJSON(CASE WHEN $first = N'{' THEN NULL ELSE CASE WHEN ISJSON(f.DetailJson) = 1 THEN f.DetailJson END END) WITH ($w) AS ra$parts
WHERE $RowFilter$skip AND ISJSON(f.DetailJson) = 1;
DECLARE @n int = (SELECT COUNT(DISTINCT id) FROM @o);
UPDATE f SET DetailIsJson = 0, ViewComponent = NULL$partsNone$markSet
$from
WHERE $RowFilter$skip AND NOT EXISTS (SELECT 1 FROM @o AS o WHERE o.id = f.FindingId);
$($tail)$answer
"@
}

function Get-SIDataTypedReadySql {
    <# 1 = the database has the columns of the one-parse derive (DetailIsJson, ViewComponent, TypedAt), else 0. #>
    "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'DetailIsJson') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ViewComponent') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'TypedAt') IS NOT NULL THEN 1 ELSE 0 END"
}

function Test-SIDataCollectionTyped {
    <# $true when the collection's rows carry the typed facet columns: TypedAt is set (by the one-parse derive with the fix
       columns, after its last range; the derive clears it when it starts again). Never throws: $false = the facets read
       DetailJson as before. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId)
    try {
        $sql = "IF COL_LENGTH('sidata.Collection', 'TypedAt') IS NULL OR COL_LENGTH('sidata.Finding', 'FixRecommendedUpdate') IS NULL SELECT 0; ELSE EXEC sp_executesql N'SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.Collection WHERE CollectionId = @c AND TypedAt IS NOT NULL) THEN 1 ELSE 0 END', N'@c int', @c = @CollectionId;"
        return ([string](& $Invoke $sql @{ CollectionId = $CollectionId } 'scalar') -eq '1')
    } catch { return $false }
}

# ---- #1318 PARSE ONCE AT INSERT (SCALE-2 #1314) ------------------------------------------------------------------------
#  The data sync's "views (derive)" phase re-read every finding's DetailJson to fill the typed columns (18.3 h at a large
#  install). Those columns depend ONLY on the row's DetailJson and its Cve, so Risk Analysis can write them when it inserts
#  the rows: its insert runs THE SAME typed statement (Get-SIDataDeriveTypedSql, -RowFilter = the rows just inserted) in the
#  same transaction, set-based, and marks each row with the switch set it used (sidata.Finding.TypedOnInsert = the mask of
#  Get-SIDataTypedMask) and with the EXACT statement it ran (sidata.Finding.TypedStatement = Get-SIDataTypedFingerprint: a
#  hash of the statement's text -- a later release whose statement differs in any expression derives the row again; only a
#  row typed by exactly the current statement is ever skipped). What depends on more than the row -- the asset key on adopt, the tier fill, the CI lifecycle, the
#  carried reports, the facets, the services -- stays in the data sync. A row without the mark (carried in, loaded from Log
#  Analytics, written before, or with another switch set) is derived exactly as before.
#  THE SWITCH SI_Data_ParseAtInsert: on (the default, owner 2026-11-23; see below); off = nothing changes;
#  shadow = the insert writes and marks the columns, the data sync derives EVERY row anyway and compares column by column
#  with what the insert wrote (a difference = a WARN line with the count and the first FindingIds + column names, never a
#  value; the derive's result is what stays); on = the data sync (and the vulnerability step's row-values fill) leave the
#  marked rows alone and do only what is left (facets, services, stamps) -- a row is left alone ONLY when its TypedStatement
#  is the current statement's fingerprint; carried and Log Analytics rows are always derived. shadow is for troubleshooting.

$script:SIDataTypedMaskBits = [ordered]@{ Base = 1; Services = 2; Fix = 4; Category = 8; RowColumns = 16; RiskParts = 32 }

function Get-SIDataParseAtInsertMode {
    <# PURE. SI_Data_ParseAtInsert: 'off' | 'shadow' | 'on' (trimmed, any case; false / 0 / no = 'off'); not set or anything
       else = 'on' (the default, owner 2026-11-23). #>
    param($Value = $(Get-Variable -Name SI_Data_ParseAtInsert -Scope Global -ValueOnly -ErrorAction SilentlyContinue))
    $v = if ($null -eq $Value) { '' } else { ([string]$Value).Trim().ToLowerInvariant() }
    if ($v -in 'shadow', 'on') { return $v }
    if ($v -in 'off', 'false', '0', 'no') { return 'off' }
    'on'
}

function Get-SIDataTypedMask {
    <# PURE. The switch set of one typed statement as a number (the mark a row carries): Base + one bit per switch. #>
    param([switch]$Services, [switch]$Fix, [switch]$Category, [switch]$RowColumns, [switch]$RiskParts)
    $b = $script:SIDataTypedMaskBits
    $m = $b.Base
    if ($Services) { $m += $b.Services }; if ($Fix) { $m += $b.Fix }; if ($Category) { $m += $b.Category }
    if ($RowColumns) { $m += $b.RowColumns }; if ($RiskParts) { $m += $b.RiskParts }
    [int]$m
}

function Get-SIDataTypedFingerprint {
    <#
        PURE. THE EXACT TYPING STATEMENT as a fingerprint (32 hex characters, the first 16 bytes of the SHA-256 of the text):
        the derive's own typed statement for this switch set, in its range form, line ends made one. Any change to any
        expression it carries (or to the switch set) is another fingerprint -- so a row typed by one release is skipped by a
        later release ONLY when that release would write it with exactly the same statement; any other row is derived again.
        Stored per row in sidata.Finding.TypedStatement.
    #>
    param([switch]$Services, [switch]$Fix, [switch]$Category, [switch]$RowColumns, [switch]$RiskParts)
    $t = (Get-SIDataDeriveTypedSql -Services:$Services -Fix:$Fix -Category:$Category -RowColumns:$RowColumns -RiskParts:$RiskParts).Replace("`r`n", "`n")
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($t)) } finally { $sha.Dispose() }
    -join @($h[0..15] | ForEach-Object { $_.ToString('X2') })
}

function ConvertTo-SIDataPrintLiteral {
    <# PURE. A fingerprint as a SQL binary literal (0x + 32 hex digits); anything else is refused (it is written into SQL). #>
    param([Parameter(Mandatory)][string]$Print)
    if ($Print -notmatch '^[0-9A-Fa-f]{32}$') { throw ("not a statement fingerprint: '{0}'" -f $Print) }
    '0x' + $Print.ToUpperInvariant()
}

function Get-SIDataParseAtInsertSkipFilter {
    <# PURE. The rows a pass leaves alone with the switch on: ONLY those typed by exactly the statement of -Print (the
       current one). Leading ' AND'. #>
    param([Parameter(Mandatory)][string]$Print)
    (' AND (f.TypedStatement IS NULL OR f.TypedStatement <> {0})' -f (ConvertTo-SIDataPrintLiteral $Print))
}

function Get-SIDataParseAtInsertReadySql {
    <# 1 = the database has the mark columns (and the one-parse derive's columns), else 0. #>
    "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'TypedOnInsert') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'TypedStatement') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'DetailIsJson') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'ViewComponent') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'TypedAt') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataParseAtInsertPlan {
    <#
        What Risk Analysis' insert writes with the switch set: the SAME switches the data sync's derive takes from the same
        database (the views' columns, the Services tables, the fix columns, RaCategory, the row values, the risk score's
        parts) and their mask. NEVER THROWS: @{ Mode; Ready; Why; Services; Fix; Category; RowColumns; RiskParts; Mask } --
        Ready = $false (with the reason) = the insert writes the rows as before.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [string]$Mode = (Get-SIDataParseAtInsertMode))
    $p = [ordered]@{ Mode = $Mode; Ready = $false; Why = ''; Services = $false; Fix = $false; Category = $false; RowColumns = $false; RiskParts = $false; Mask = 0; Print = '' }
    if ($Mode -eq 'off') { $p.Why = 'off'; return [pscustomobject]$p }
    try {
        $one = { param([string]$s) ([string](& $Invoke $s @{} 'scalar')) -eq '1' }
        if (-not (& $one (Get-SIDataParseAtInsertReadySql)) -or -not (& $one (Get-SIDataViewsSchemaCheckSql))) {
            $p.Why = 'the database does not have the columns for it yet (the updater adds them)'; return [pscustomobject]$p
        }
        $p.Services = & $one (Get-SIDataServicesSchemaCheckSql)
        $p.Fix = & $one (Get-SIDataFixSchemaCheckSql)
        $p.Category = & $one "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'RaCategory') IS NOT NULL THEN 1 ELSE 0 END"
        $p.RowColumns = & $one "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'RaFillRiskFactorConsequence') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RaRowsAt') IS NOT NULL THEN 1 ELSE 0 END"
        $p.RiskParts = Test-SIDataRiskPartsReady -Invoke $Invoke
        $p.Mask = Get-SIDataTypedMask -Services:$p.Services -Fix:$p.Fix -Category:$p.Category -RowColumns:$p.RowColumns -RiskParts:$p.RiskParts
        $p.Print = Get-SIDataTypedFingerprint -Services:$p.Services -Fix:$p.Fix -Category:$p.Category -RowColumns:$p.RowColumns -RiskParts:$p.RiskParts
        $p.Ready = $true
    } catch { $p.Ready = $false; $p.Why = 'the database could not be read for it: ' + $_.Exception.Message }
    [pscustomobject]$p
}

function Get-SIDataTypedInsertSql {
    <#
        PURE. The typed statement for the rows a batch just wrote: Get-SIDataDeriveTypedSql with the plan's switches, over the
        rows whose FindingId the batch put in -IdTable (a table variable with column id), marking each with the plan's mask;
        no answer of its own (the batch answers its own count). The caller declares -IdTable and @CollectionId.
    #>
    param([Parameter(Mandatory)]$Plan, [string]$IdTable = '@ins')
    # #1498 IN SLICES OF THE IDS, each its own statement: with row locks (the full-key FORCESEEK of Get-SIDataDeriveTypedSql -IdTable; no ROWLOCK hint since 3.1.58 -- the columnstore index refuses it) a statement over more
    # than ~5,000 rows would have its row locks ESCALATED to the whole table (sidata.Finding keeps the default escalation) --
    # every other worker's insert would then wait. 3,000 rows a statement stays below the threshold with its page intent locks.
    # THE INSERT BEFORE IT is not sliced: its batches are sized by their text (Write-SIDataLoadRows), not by rows, and can hold
    # more than 5,000 rows -- its own row locks may then be escalated to the table while it writes. That is waiting (another
    # worker's insert waits until this batch commits), never a deadlock: this update no longer reads another writer's rows.
    # Measured at 100,000 rows and 4 workers: 4.4 s of lock waits in all.
    # The rows are reached only through the slice's ids (the join): the filter names the collection, never a range. The same
    # rows, the same values, in one transaction as before.
    $body = Get-SIDataDeriveTypedSql -Services:([bool]$Plan.Services) -Fix:([bool]$Plan.Fix) -Category:([bool]$Plan.Category) -RowColumns:([bool]$Plan.RowColumns) -RiskParts:([bool]$Plan.RiskParts) `
        -RowFilter 'f.CollectionId = CONVERT(int, @CollectionId)' -Mark ([int]$Plan.Mask) -MarkPrint ([string]$Plan.Print) -NoAnswer -IdTable '@tslice'
    @"
DECLARE @tslice TABLE (id bigint NOT NULL PRIMARY KEY);
DECLARE @tafter bigint = -9223372036854775808;
WHILE 1 = 1
BEGIN
DELETE FROM @tslice;
INSERT @tslice (id) SELECT TOP (3000) id FROM $IdTable WHERE id > @tafter ORDER BY id;
IF @@ROWCOUNT = 0 BREAK;
SELECT @tafter = MAX(id) FROM @tslice;
$body
END
"@
}

function Get-SIDataParseAtInsertShadowSql {
    <#
        PURE. SHADOW: one range's pass (-Body: its statement, which leaves its row count in @n and answers nothing) wrapped in
        a compare. Before the pass, the -Columns of the range's rows that carry the insert's values (-Snapshot: the condition
        on f) are kept aside; after it, each is compared with what the pass wrote, byte for byte (NULL = NULL; the text, the
        number and the flag as stored). Answers ONE text 'n|compared|differing|sample' -- the sample is the first 5
        differing rows as 'FindingId <id>: <column names>', never a value. The pass's own result is what stays.
    #>
    param([Parameter(Mandatory)][string]$Body, [Parameter(Mandatory)][string[]]$Columns, [Parameter(Mandatory)][string]$Snapshot)
    $sel = (@($Columns | ForEach-Object { 'f.[{0}]' -f $_ })) -join ', '
    $cmp = (@($Columns | ForEach-Object { "CASE WHEN EXISTS (SELECT CONVERT(varbinary(max), b.[{0}]) EXCEPT SELECT CONVERT(varbinary(max), f.[{0}])) THEN N', {0}' END" -f $_ })) -join ",`r`n           "
    @"
SET NOCOUNT ON;
IF OBJECT_ID(N'tempdb..#pai') IS NOT NULL DROP TABLE #pai;
SELECT f.FindingId, $sel INTO #pai FROM sidata.Finding AS f
WHERE f.CollectionId = @CollectionId AND f.FindingId > @After AND f.FindingId <= @Upto AND $Snapshot;
$Body
DECLARE @pc int = (SELECT COUNT(*) FROM #pai);
DECLARE @pd TABLE (id bigint NOT NULL, cols nvarchar(4000) NOT NULL);
INSERT @pd (id, cols)
SELECT x.FindingId, STUFF(x.c, 1, 2, N'') FROM (
    SELECT b.FindingId, CONCAT(
           $cmp) AS c
    FROM #pai AS b JOIN sidata.Finding AS f ON f.CollectionId = @CollectionId AND f.FindingId = b.FindingId) AS x
WHERE x.c <> N'';
DROP TABLE #pai;
DECLARE @pdn int = (SELECT COUNT(*) FROM @pd);
DECLARE @ps nvarchar(4000) = (SELECT LEFT(STRING_AGG(CONVERT(nvarchar(max), CONCAT(N'FindingId ', t.id, N': ', t.cols)), N'; ') WITHIN GROUP (ORDER BY t.id), 4000)
                              FROM (SELECT TOP (5) id, cols FROM @pd ORDER BY id) AS t);
SELECT CONCAT(@n, N'|', @pc, N'|', @pdn, N'|', @ps);
"@
}

function Get-SIDataParseAtInsertShadowSummary {
    <# PURE. The ranges' shadow answers (Invoke-SIDataFindingRanges -Answers: 'compared|differing|sample') added up:
       @{ Compared; Differ; Sample (the first ranges' samples, at most 5 rows) }. #>
    param([AllowEmptyCollection()][string[]]$Answers = @())
    $c = 0L; $d = 0L; $s = New-Object System.Collections.Generic.List[string]
    foreach ($a in @($Answers)) {
        if (-not $a) { continue }
        $x = ([string]$a).Split([char]'|', 3)
        $c += [long]$x[0]; if ($x.Count -gt 1) { $d += [long]$x[1] }
        if ($x.Count -gt 2 -and $x[2]) { foreach ($e in $x[2].Split(@('; '), [StringSplitOptions]::RemoveEmptyEntries)) { if ($s.Count -lt 5) { $s.Add($e) } } }
    }
    [pscustomobject]@{ Compared = $c; Differ = $d; Sample = ($s -join '; ') }
}

function Write-SIDataParseAtInsertShadowLine {
    <# The shadow compare's one line: INFO when every compared row is identical, WARN with the count and the first rows'
       FindingIds + column names when not (never a value). -What: what was compared. #>
    param([Parameter(Mandatory)]$Summary, [Parameter(Mandatory)][string]$What, [scriptblock]$Log)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    if ($Summary.Differ -gt 0) {
        & $Log 'WARN' ([string]::Format($inv, '{0}: {1} of {2} row(s) whose values were worked out when Risk Analysis stored them differ from the values worked out here -- the values worked out here are kept; first: {3}', $What, $Summary.Differ, $Summary.Compared, $Summary.Sample))
    } else {
        & $Log 'INFO' ([string]::Format($inv, '{0}: {1} row(s) whose values were worked out when Risk Analysis stored them compared with the values worked out here -- all identical (the values worked out here are kept)', $What, $Summary.Compared))
    }
}

function Get-SIDataFacetSql {
    <#
        The collection's aggregates for the facet views, replacing what it held, and DerivedAt -- one transaction, so a
        reader sees the old set or the new one, never half. A list value (tactic, technique, tag) counts each finding
        once per distinct item. CVSS bands are the CVSS v3 qualitative ratings.
        -Counted (#264): the same aggregates over the findings WITHOUT an exemption mark, into sidata.FindingFacetCounted;
        DerivedAt is not touched (the exempted step stamps ExemptedDerivedAt; a DerivedAt newer than it makes the twin stale).
    #>
    param([switch]$Counted, [switch]$Typed)
    $table = 'FindingFacet'; $mark = ''
    $stamp = "UPDATE sidata.Collection SET DerivedAt = SYSUTCDATETIME() WHERE CollectionId = @CollectionId;"
    if ($Counted) { $table = 'FindingFacetCounted'; $mark = ' AND ExemptionId IS NULL'; $stamp = '' }
    (@'
SET XACT_ABORT ON;
CREATE TABLE #ff (Facet nvarchar(16) NOT NULL, Value nvarchar(256) NOT NULL, Findings int NOT NULL, Assets int NOT NULL,
                  ScoreTotal float NOT NULL, WeightedTotal float NULL, MaxScore float NULL);
{FACTS}
INSERT #ff (Facet, Value, Findings, Assets, ScoreTotal, WeightedTotal, MaxScore)
SELECT Facet, Value, COUNT(*), COUNT(DISTINCT AssetKey), ISNULL(SUM(RiskScore), 0), SUM(RiskScoreWeighted), MAX(RiskScore)
FROM d GROUP BY Facet, Value;
BEGIN TRAN;
DELETE FROM sidata.{TABLE} WHERE CollectionId = @CollectionId;
INSERT sidata.{TABLE} (CollectionId, Facet, Value, Findings, Assets, ScoreTotal, WeightedTotal, MaxScore)
SELECT @CollectionId, Facet, Value, Findings, Assets, ScoreTotal, WeightedTotal, MaxScore FROM #ff;
DECLARE @n int = @@ROWCOUNT;
{STAMP}
COMMIT;
SELECT @n;
'@).Replace('{FACTS}', (Get-SIDataFacetFactsSql -Where ('CollectionId = @CollectionId' + $mark) -Typed:$Typed)).Replace('{TABLE}', $table).Replace('{STAMP}', $stamp)
}

function Get-SIDataFacetFactsSql {
    <#
        THE facts of the facet aggregates, ONE text for the whole-collection statement (Get-SIDataFacetSql) and the ranged
        one (Get-SIDataFacetRangeSql): the CTE chain f -> facts -> d over the findings -Where selects -- d is one row per
        (finding, facet, value), a value counted once per finding. -FixColumn: the recommended update from the finding's
        stored column (FixRecommendedUpdate, written by the derive with the SAME expression just before) instead of
        parsing DetailJson again -- the same value, one JSON parse less per finding.
    #>
    param([Parameter(Mandatory)][string]$Where, [switch]$FixColumn,
          # #1273 the collection carries the one-parse derive's typed columns (Test-SIDataCollectionTyped): the component, the
          # fix and "is JSON" from typed columns written with the SAME expressions -- DetailJson is not read at all
          [switch]$Typed)
    $fix = "CASE WHEN ISJSON(DetailJson) = 1 THEN LEFT(NULLIF(LTRIM(RTRIM(JSON_VALUE(DetailJson, '$.si_fix_recommended_update'))), N''), 1000) END AS FixUpdate"
    if ($FixColumn) { $fix = 'CASE WHEN ISJSON(DetailJson) = 1 THEN FixRecommendedUpdate END AS FixUpdate' }
    $comp = "CASE WHEN ISJSON(DetailJson) = 1 THEN LEFT(NULLIF(LTRIM(RTRIM(JSON_VALUE(DetailJson, '$.si_component'))), N''), 64) END AS Component"
    if ($Typed) {
        $fix = 'CASE WHEN DetailIsJson = 1 THEN FixRecommendedUpdate END AS FixUpdate'
        $comp = 'CASE WHEN DetailIsJson = 1 THEN ViewComponent END AS Component'
    }
    (@'
WITH f AS (
    SELECT FindingId, AssetKey, RiskScore, RiskScoreWeighted, RiskRating, MitreTactics, MitreTechniques, ComplianceTags, Cvss,
           Severity, Tier, SecurityDomain, ReportName, Category, Subcategory, DepartmentName,
           {COMP},
           {FIX}
    -- #855: the facets count ACTIVE CIs only (a finding no CI carries, or of an unstamped collection, counts as active) -- their
    -- key (CollectionId, Facet, Value) cannot take the lifecycle in an additive schema; the views say so
    FROM sidata.Finding WHERE {WHERE} AND (CiLifecycle IS NULL OR CiLifecycle = N'active')
), facts AS (
    SELECT FindingId, N'rating' AS Facet, COALESCE(RiskRating, N'(none)') AS Value, AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'cvss', CASE WHEN Cvss IS NULL THEN N'(none)' WHEN Cvss >= 9 THEN N'Critical (9.0-10)' WHEN Cvss >= 7 THEN N'High (7.0-8.9)'
                                              WHEN Cvss >= 4 THEN N'Medium (4.0-6.9)' WHEN Cvss > 0 THEN N'Low (0.1-3.9)' ELSE N'None (0)' END, AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'score', COALESCE(CONVERT(nvarchar(32), CONVERT(decimal(19, 1), RiskScore)), N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'weighted', COALESCE(CONVERT(nvarchar(32), CONVERT(bigint, FLOOR(RiskScoreWeighted))), N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'severity', COALESCE(Severity, N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'tier', COALESCE(CONVERT(nvarchar(8), Tier), N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'domain', COALESCE(SecurityDomain, N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'report', COALESCE(ReportName, N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    -- the findings grid's Category / Subcategory / Department dropdowns (owner 2026-10-28: "i would like these to be dropdowns")
    UNION ALL SELECT FindingId, N'category', COALESCE(Category, N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'subcategory', COALESCE(Subcategory, N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'department', COALESCE(DepartmentName, N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT FindingId, N'component', COALESCE(Component, N'(none)'), AssetKey, RiskScore, RiskScoreWeighted FROM f
    UNION ALL SELECT f.FindingId, N'tactic', LTRIM(RTRIM(s.value)), f.AssetKey, f.RiskScore, f.RiskScoreWeighted FROM f CROSS APPLY STRING_SPLIT(f.MitreTactics, N';') AS s WHERE f.MitreTactics IS NOT NULL
    UNION ALL SELECT f.FindingId, N'technique', LTRIM(RTRIM(s.value)), f.AssetKey, f.RiskScore, f.RiskScoreWeighted FROM f CROSS APPLY STRING_SPLIT(f.MitreTechniques, N';') AS s WHERE f.MitreTechniques IS NOT NULL
    UNION ALL SELECT f.FindingId, N'tag', LTRIM(RTRIM(s.value)), f.AssetKey, f.RiskScore, f.RiskScoreWeighted FROM f CROSS APPLY STRING_SPLIT(f.ComplianceTags, N';') AS s WHERE f.ComplianceTags IS NOT NULL
    UNION ALL SELECT f.FindingId, N'update', LTRIM(RTRIM(s.value)), f.AssetKey, f.RiskScore, f.RiskScoreWeighted FROM f CROSS APPLY STRING_SPLIT(f.FixUpdate, N';') AS s WHERE f.FixUpdate IS NOT NULL
), d AS (
    SELECT DISTINCT FindingId, Facet, LEFT(Value, 256) AS Value, AssetKey, RiskScore, RiskScoreWeighted FROM facts WHERE Value <> N''
)
'@).Replace('{COMP}', $comp).Replace('{FIX}', $fix).Replace('{WHERE}', $Where).TrimEnd()
}

# ---- THE FACETS IN FINDING RANGES (a large collection) --------------------------------------------------------------
#  Live 2026-10-19 (two large installs, 885,300 and 1,164,897 findings in one collection): the whole-collection facet
#  statement (Get-SIDataFacetSql) ran past the data sync's SQL limit, so DerivedAt was never stamped and every run derived
#  the collection again and failed the same way. The SAME aggregates are now built in FindingId ranges -- sized from their
#  measured time and paced by the database's load, exactly as the derive's ranges -- each range staging its partial
#  aggregate per (facet, value, CI) in sidata.FindingFacetStage; ONE closing statement groups the staged rows per (facet,
#  value) and replaces the collection's aggregate (and stamps DerivedAt) in one transaction, as before. The ranges cut the
#  findings in disjoint sets, so: findings = the sum of the ranges' counts, CIs = the distinct CI keys over all ranges
#  (COUNT(DISTINCT), a CI without a key is not counted -- as before), scores = the sums and the maximum. Same rows.
#  A database without the stage table (its schema not applied yet) builds the facets in one statement, as before.

function Get-SIDataFacetStageReadySql { "SELECT CASE WHEN OBJECT_ID('sidata.FindingFacetStage') IS NOT NULL THEN 1 ELSE 0 END" }

function Get-SIDataFacetStageClearSql {
    <# One batch of a collection's staged facet rows of one variant (-Counted = @Counted 1), for Invoke-SIDataBatchedDelete. #>
    "DELETE TOP (@Batch) FROM sidata.FindingFacetStage WHERE CollectionId = @CollectionId AND Counted = @Counted; SELECT @@ROWCOUNT;"
}

function Get-SIDataFacetRangeSql {
    <# One FindingId range (@After, @Upto] of one collection: its partial facet aggregate per (facet, value, CI), staged.
       -Counted: the findings without an exemption mark. Returns the rows staged. #>
    param([switch]$Counted, [switch]$FixColumn, [switch]$Typed)
    $where = 'CollectionId = @CollectionId AND FindingId > @After AND FindingId <= @Upto'
    if ($Counted) { $where += ' AND ExemptionId IS NULL' }
    (@'
SET NOCOUNT ON;
{FACTS}
INSERT sidata.FindingFacetStage (CollectionId, Counted, Facet, Value, AssetKey, Findings, ScoreTotal, WeightedTotal, MaxScore)
SELECT @CollectionId, {C}, Facet, Value, AssetKey, COUNT(*), SUM(RiskScore), SUM(RiskScoreWeighted), MAX(RiskScore)
FROM d GROUP BY Facet, Value, AssetKey;
SELECT @@ROWCOUNT;
'@).Replace('{FACTS}', (Get-SIDataFacetFactsSql -Where $where -FixColumn:$FixColumn -Typed:$Typed)).Replace('{C}', $(if ($Counted) { '1' } else { '0' }))
}

function Get-SIDataFacetFinishSql {
    <# The collection's aggregate from its staged ranges, replacing what it held -- and DerivedAt (not for -Counted) -- in ONE
       transaction (a reader sees the old set or the new one). Returns the aggregate's rows. #>
    param([switch]$Counted)
    $table = 'FindingFacet'; $c = '0'
    $stamp = "UPDATE sidata.Collection SET DerivedAt = SYSUTCDATETIME() WHERE CollectionId = @CollectionId;"
    if ($Counted) { $table = 'FindingFacetCounted'; $c = '1'; $stamp = '' }
    (@'
SET XACT_ABORT ON;
CREATE TABLE #ff (Facet nvarchar(16) NOT NULL, Value nvarchar(256) NOT NULL, Findings int NOT NULL, Assets int NOT NULL,
                  ScoreTotal float NOT NULL, WeightedTotal float NULL, MaxScore float NULL);
INSERT #ff (Facet, Value, Findings, Assets, ScoreTotal, WeightedTotal, MaxScore)
SELECT Facet, Value, SUM(Findings), COUNT(DISTINCT AssetKey), ISNULL(SUM(ScoreTotal), 0), SUM(WeightedTotal), MAX(MaxScore)
FROM sidata.FindingFacetStage WHERE CollectionId = @CollectionId AND Counted = {C}
GROUP BY Facet, Value;
BEGIN TRAN;
DELETE FROM sidata.{TABLE} WHERE CollectionId = @CollectionId;
INSERT sidata.{TABLE} (CollectionId, Facet, Value, Findings, Assets, ScoreTotal, WeightedTotal, MaxScore)
SELECT @CollectionId, Facet, Value, Findings, Assets, ScoreTotal, WeightedTotal, MaxScore FROM #ff;
DECLARE @n int = @@ROWCOUNT;
{STAMP}
COMMIT;
SELECT @n;
'@).Replace('{TABLE}', $table).Replace('{C}', $c).Replace('{STAMP}', $stamp)
}

$script:SIDataFacetStageMissingSaid = $false

function Invoke-SIDataFacet {
    <#
        ONE collection's facet aggregate (-Counted: its counted twin): in FindingId ranges through the stage table when the
        database has it, else in one statement (said once per process). The ranges are sized from their measured time
        (-TargetMs, -BatchSize carries the size between calls) and paced by the database's load. What an earlier run left
        staged for the collection is removed first; the staged rows are removed after the aggregate is replaced.
        -Log { param($Level, $Message) }: a line about once a minute while the ranges run, and the total at the end.
        Returns the aggregate's rows (as the one statement did).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId, [switch]$Counted, [switch]$FixColumn,
          [ref]$BatchSize, [long]$TargetMs = 5000, [scriptblock]$Log,
          # #1273 the collection carries the typed facet columns (Test-SIDataCollectionTyped): DetailJson is not read
          [switch]$Typed,
          # 3.1.83 (confirmation review): set to why when the build was DEFERRED beside a paused index build -- nothing built, the
          # old aggregate kept; the caller must not stamp it (an empty result answers 0 and leaves this unset)
          [ref]$Deferred)
    $ready = $false
    try { $ready = ([int](& $Invoke (Get-SIDataFacetStageReadySql) @{} 'scalar')) -eq 1 } catch { $ready = $false }
    if (-not $ready) {
        if (-not $script:SIDataFacetStageMissingSaid -and $Log) {
            $script:SIDataFacetStageMissingSaid = $true
            & $Log 'WARN' 'facets      : the database does not have the table that builds the facet counts in parts yet -- they are built in one statement (the next update adds the table).'
        }
        return [int](& $Invoke (Get-SIDataFacetSql -Counted:$Counted -Typed:$Typed) @{ CollectionId = $CollectionId } 'scalar')
    }
    $cv = $(if ($Counted) { 1 } else { 0 })
    $del = [long]0
    # 3.1.83 (scoped review): a clear SQL Server refuses beside a paused index build (Invoke-SIDataBatchedDelete stops) -- the rows
    # an earlier run left staged would be counted twice, and one statement over a large collection is what ran past the SQL limit:
    # NOTHING is built now. The collection keeps the facet counts it had (its finish is not run, so its derive is not stamped and
    # the next pass builds them again), one INFO line; the staged rows go with the next clear or with the collection's removal
    # (Get-SIDataPurgeCollectionSql). Answers 0 and sets -Deferred (an empty aggregate answers 0 with -Deferred unset).
    $fst = $false; $fsw = ''
    [void](Invoke-SIDataBatchedDelete -Invoke $Invoke -Sql (Get-SIDataFacetStageClearSql) -Params @{ CollectionId = $CollectionId; Counted = $cv } -BatchSize ([ref]$del) -Stopped ([ref]$fst) -StopWhy ([ref]$fsw))
    if ($fst) {
        if ($Log) { & $Log 'INFO' ("facets      : the facet counts' staging rows could not be cleared beside {0} -- the collection keeps the facet counts it had; the next pass builds them again" -f $(if ($fsw) { $fsw } else { 'a paused index build' })) }
        if ($Deferred) { $Deferred.Value = $(if ($fsw) { $fsw } else { 'a paused index build' }) }
        return 0
    }
    $bRaw = & $Invoke (Get-SIDataFindingBoundsSql) @{ CollectionId = $CollectionId } 'reader'
    $b = @($bRaw) | Select-Object -First 1
    if ($b -and $null -ne $b['Lo'] -and -not ($b['Lo'] -is [System.DBNull])) {
        $lo = [long]$b['Lo']; $hi = [long]$b['Hi']
        $size = [long]20000; if ($BatchSize -and $BatchSize.Value -gt 0) { $size = [long]$BatchSize.Value }
        $after = $lo - 1
        $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
        $sql = Get-SIDataFacetRangeSql -Counted:$Counted -FixColumn:$FixColumn -Typed:$Typed
        $all = [Diagnostics.Stopwatch]::StartNew(); $saidAt = 0.0; $ranges = 0
        while ($after -lt $hi) {
            if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs; if ($pace.Shrink) { $size = [Math]::Max(500L, [long][Math]::Floor($size / 2)) } }
            $upto = [Math]::Min($hi, $after + $size)
            $sw = [Diagnostics.Stopwatch]::StartNew()
            [void](& $Invoke $sql @{ CollectionId = $CollectionId; After = $after; Upto = $upto } 'scalar')
            $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
            $after = $upto; $ranges++
            $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 500
            if ($Log -and ($all.Elapsed.TotalSeconds - $saidAt) -ge 60) {
                $saidAt = $all.Elapsed.TotalSeconds
                $pct = [int][Math]::Floor(100.0 * [double]($after - $lo + 1) / [double]([Math]::Max(1L, $hi - $lo + 1)))
                & $Log 'INFO' ("facets      : the facet counts of the collection are being built -- {0} % of its findings so far" -f $pct)
            }
        }
        if ($BatchSize) { $BatchSize.Value = $size }
    }
    $n = [int](& $Invoke (Get-SIDataFacetFinishSql -Counted:$Counted) @{ CollectionId = $CollectionId } 'scalar')
    $del = [long]0
    # (3.1.83 review round 2: the aggregate is already replaced -- staging rows a paused index build kept from being removed stay,
    # and the next build of this collection in parts removes them first; one INFO line)
    $fst = $false; $fsw = ''
    [void](Invoke-SIDataBatchedDelete -Invoke $Invoke -Sql (Get-SIDataFacetStageClearSql) -Params @{ CollectionId = $CollectionId; Counted = $cv } -BatchSize ([ref]$del) -Stopped ([ref]$fst) -StopWhy ([ref]$fsw))
    if ($fst -and $Log) { & $Log 'INFO' ("facets      : the facet counts are built; their staging rows stay beside {0} -- the next build of this collection removes them first" -f $(if ($fsw) { $fsw } else { 'a paused index build' })) }
    $n
}

# ------------------------------------------------------------------------------------------------------------------
#  THE SERVICES VIEW (#255): which CMDB service(s) each CI belongs to -- ONE resolver -- and the risk per service
# ------------------------------------------------------------------------------------------------------------------
#
#  THE RESOLVER CONTRACT. "Which service(s) does a CI belong to" is answered in ONE place: the ordered list of
#  membership sources returned by Get-SIDataServiceSources. Each source is @{ Name; Sql }:
#    Name  1-32 of [A-Za-z0-9._-]; stamped on every membership it contributes (ServiceMember.Source)
#    Sql   ONE read-only SELECT (no ';', no write or DDL verb) returning the columns AssetKey (the sidata CI key),
#          ServiceKey (the service's stable id -- its CMDB number), ServiceName (display name, may be NULL), for the
#          collection @CollectionId (the only parameter). It may read sidata.* and cfg.* (an SI-homed CMDB).
#  A CI may belong to several services (one row per service). The same (service, CI) from two sources is kept once,
#  stamped with the EARLIER source in the list. Only CIs with findings in the collection are kept.
#  A new source (the SI-homed CMDB, an external CSV / ServiceNow CMDB) plugs in with Register-SIDataServiceSource;
#  -Replace makes the registered sources the whole list (e.g. an SI-homed CMDB that is authoritative).
#  Get-SIDataServicesSql turns the list into ServiceMember (the resolver's output) and the two aggregates.
#  A membership change after a collection was derived is picked up by setting its ServicesDerivedAt to NULL (the next
#  data sync re-derives it); a collection's membership is otherwise frozen as it was when it was derived.

$script:SIDataServiceSourcesRegistered = @()
$script:SIDataServiceSourcesReplace = $false

function Get-SIDataServiceSourceDefault {
    <# The first source: the CMDB service Risk Analysis carried on the CI's finding rows (cmdbId, else cmdbName). #>
    @{ Name = 'risk-analysis'; Sql = @'
SELECT f.AssetKey, COALESCE(f.CmdbId, f.CmdbName) AS ServiceKey, MAX(COALESCE(f.CmdbName, f.CmdbId)) AS ServiceName
FROM sidata.Finding AS f
WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NOT NULL AND COALESCE(f.CmdbId, f.CmdbName) IS NOT NULL
GROUP BY f.AssetKey, COALESCE(f.CmdbId, f.CmdbName)
'@ }
}

function Test-SIDataServiceSource {
    <# Throws when a source does not keep the contract. #>
    param([Parameter(Mandatory)]$Source)
    $n = [string]$Source.Name; $q = [string]$Source.Sql
    if ($n -notmatch '^[A-Za-z0-9._-]{1,32}$') { throw ("service source '{0}': the name must be 1-32 of letters, digits, '.', '_' or '-'." -f $n) }
    if ($q -notmatch '^\s*SELECT\s') { throw ("service source '{0}': the statement must be ONE SELECT." -f $n) }
    if ($q.Contains(';')) { throw ("service source '{0}': the statement must be ONE SELECT (no ';')." -f $n) }
    if ($q -match '(?i)\b(INSERT|UPDATE|DELETE|MERGE|DROP|ALTER|TRUNCATE|CREATE|EXEC|EXECUTE|GRANT|INTO)\b') { throw ("service source '{0}': the statement must be read-only." -f $n) }
    foreach ($c in 'AssetKey', 'ServiceKey', 'ServiceName') { if ($q -notmatch "\b$c\b") { throw ("service source '{0}': the statement must return {1}." -f $n, $c) } }
    foreach ($m in [regex]::Matches($q, '@(\w+)')) { if ($m.Groups[1].Value -ne 'CollectionId') { throw ("service source '{0}': @CollectionId is the only parameter (found @{1})." -f $n, $m.Groups[1].Value) } }
}

function Register-SIDataServiceSource {
    <# Adds a membership source after the ones already in the list; -Replace: the registered sources become the whole list. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Sql, [switch]$Replace)
    $src = @{ Name = $Name; Sql = $Sql }
    Test-SIDataServiceSource -Source $src
    $script:SIDataServiceSourcesRegistered = @(@($script:SIDataServiceSourcesRegistered | Where-Object { $_.Name -ne $Name }) + $src)
    if ($Replace) { $script:SIDataServiceSourcesReplace = $true }
}

function Reset-SIDataServiceSources {
    <# Back to the default list (the Risk Analysis source only). #>
    $script:SIDataServiceSourcesRegistered = @()
    $script:SIDataServiceSourcesReplace = $false
}

function Get-SIDataServiceSources {
    <# THE resolver's source list, in precedence order. #>
    $list = @()
    if (-not $script:SIDataServiceSourcesReplace) { $list += (Get-SIDataServiceSourceDefault) }
    $list += @($script:SIDataServiceSourcesRegistered)
    foreach ($s in $list) { Test-SIDataServiceSource -Source $s }
    , @($list)
}

# ---- THE CMDB AS A SERVICE SOURCE (#256) ---------------------------------------------------------------------------
#  The Pro database's own CMDB (sql\si-pro-settings.sql: cfg.CmdbService / cfg.CmdbServiceAsset, SI-homed or filled
#  from an external CSV / ServiceNow) plugs into the resolver above as ONE source, through cfg.vCmdbAssetService -- the
#  memberships of the AUTHORITATIVE CMDB only. When it is configured it REPLACES the list (an authoritative CMDB is the
#  answer, not one more opinion); when it is not, the Risk Analysis source (cmdbId / cmdbName from CMDB.csv via the
#  Reconcile stage) stays the fallback. "Configured" = an external source is chosen, or the SI-homed CMDB holds at
#  least one service in force.

$script:SIDataCmdbSourceUsed = $false

function Get-SIDataCmdbStateSql {
    <# Whether the CMDB tables exist, the authoritative source and how many of its services are in force. #>
    @'
IF OBJECT_ID(N'cfg.vCmdbAssetService') IS NULL OR OBJECT_ID(N'cfg.vCmdbSource') IS NULL OR OBJECT_ID(N'cfg.vCmdbService') IS NULL
    SELECT 0 AS HasCmdb, N'SI' AS ActiveSource, 0 AS Services
ELSE
    SELECT 1 AS HasCmdb, (SELECT ActiveSource FROM cfg.vCmdbSource) AS ActiveSource, (SELECT COUNT(*) FROM cfg.vCmdbService) AS Services
'@
}

function Get-SIDataCmdbServiceSourceName {
    <# The name stamped on the memberships the CMDB contributes (sidata.ServiceMember.Source). #>
    param([string]$ActiveSource)
    switch ($ActiveSource) { 'External-CSV' { 'cmdb-csv' } 'External-Connector' { 'cmdb-servicenow' } default { 'cmdb-si' } }
}

function Get-SIDataCmdbServiceSourceSql {
    <# The CMDB's memberships of the CIs with findings in the collection: ServiceKey = the service number. #>
    @'
SELECT v.AssetKey, v.ServiceNumber AS ServiceKey, v.ServiceName AS ServiceName
FROM cfg.vCmdbAssetService AS v
WHERE v.AssetKey IN (SELECT f.AssetKey FROM sidata.Finding AS f WHERE f.CollectionId = @CollectionId)
'@
}

function Get-SIDataCmdbRuleSourceSql {
    <#
        The CMDB's services the PROFILE RULES gave a CI (a rule's set.cmdbId, stamped on the findings by Risk Analysis): the
        v2.2 way an asset belongs to a service, and how a migrated CMDB.csv (which has no links) keeps its members. Only a
        service of the AUTHORITATIVE CMDB counts, under its service number: a migrated service answers to its v2.2 cmdbID
        (ExternalId), every other one to its number -- the key Read-SICmdbProServices hands the profilers.
    #>
    @'
SELECT f.AssetKey, v.ServiceNumber AS ServiceKey, MAX(v.Name) AS ServiceName
FROM sidata.Finding AS f
JOIN cfg.vCmdbService AS v ON f.CmdbId = (CASE WHEN v.Source = N'SI' AND NULLIF(v.ExternalId, N'') IS NOT NULL THEN v.ExternalId ELSE v.ServiceNumber END)
WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NOT NULL AND NULLIF(f.CmdbId, N'') IS NOT NULL
GROUP BY f.AssetKey, v.ServiceNumber
'@
}

function Use-SIDataCmdbServiceSource {
    <#
        Reads the CMDB's state and, when it is configured, makes it THE service source (Register-SIDataServiceSource
        -Replace). Returns @{ HasCmdb; ActiveSource; Services; Used; Name }. A database without the CMDB tables keeps the
        default list.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    if ($script:SIDataCmdbSourceUsed) { Reset-SIDataServiceSources; $script:SIDataCmdbSourceUsed = $false }
    $raw = & $Invoke (Get-SIDataCmdbStateSql) @{} 'reader'
    $row = @($raw) | Where-Object { $_ } | Select-Object -First 1
    $st = [ordered]@{ HasCmdb = $false; ActiveSource = 'SI'; Services = 0; Used = $false; Name = $null }
    if ($row) {
        $st.HasCmdb = ([int]$row['HasCmdb'] -eq 1); $st.ActiveSource = [string]$row['ActiveSource']; $st.Services = [int]$row['Services']
    }
    if ($st.HasCmdb -and ($st.ActiveSource -ne 'SI' -or $st.Services -gt 0)) {
        $st.Name = Get-SIDataCmdbServiceSourceName -ActiveSource $st.ActiveSource
        Register-SIDataServiceSource -Name $st.Name -Sql (Get-SIDataCmdbServiceSourceSql) -Replace
        # after the links: the services the profile rules gave a CI, mapped onto the same CMDB (a link wins on a tie)
        Register-SIDataServiceSource -Name ($st.Name + '-rule') -Sql (Get-SIDataCmdbRuleSourceSql)
        $script:SIDataCmdbSourceUsed = $true
        $st.Used = $true
    }
    [pscustomobject]$st
}

function Get-SIDataFixSchemaCheckSql {
    <# 1 when the database carries the finding's fix columns (si-data-schema.sql, #590), else 0. #>
    "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'FixRemediation') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'FixRecommendedUpdate') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'FixRecommendedUpdateId') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'AffectedSoftware') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataServicesSchemaCheckSql {
    <# 1 when the database carries the Services view's columns and tables (si-data-schema.sql, #255), else 0. #>
    "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'CmdbId') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'ServicesDerivedAt') IS NOT NULL AND OBJECT_ID('sidata.ServiceMember') IS NOT NULL AND OBJECT_ID('sidata.ServiceAsset') IS NOT NULL AND OBJECT_ID('sidata.ServiceRisk') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataServicesSql {
    <#
        ONE collection: the resolver's membership (every source, in order), the per-(service, CI) and per-service
        aggregates, replacing what the collection held, and ServicesDerivedAt -- one transaction. Returns the number of
        service rows (the no-service row included). Severity: Critical = critical / very high, Medium = medium-high / medium /
        moderate; informational and unknown severities count in Findings only.
        -Counted (#264): the same aggregates over the findings WITHOUT an exemption mark, into sidata.ServiceAssetCounted /
        ServiceRiskCounted. Membership is NOT resolved again: the collection's sidata.ServiceMember (the resolver's output)
        is reused, so a service holds the same CIs in both variants (minus a CI whose every finding is exempted).
    #>
    param([object[]]$Sources = (Get-SIDataServiceSources), [switch]$Counted)
    $ins = New-Object System.Collections.Generic.List[string]
    $i = 0
    if ($Counted) {
        $ins.Add("INSERT #m (AssetKey, ServiceKey, ServiceName, Source, Prio)`r`nSELECT sm.AssetKey, sm.ServiceKey, sm.ServiceName, sm.Source, 1 FROM sidata.ServiceMember AS sm WHERE sm.CollectionId = @CollectionId;")
    }
    else {
        foreach ($s in @($Sources)) {
            Test-SIDataServiceSource -Source $s
            $i++
            $ins.Add(("INSERT #m (AssetKey, ServiceKey, ServiceName, Source, Prio)`r`nSELECT LEFT(src.AssetKey, 400), LEFT(LTRIM(RTRIM(src.ServiceKey)), 256), LEFT(src.ServiceName, 400), N'{0}', {1}`r`nFROM (`r`n{2}`r`n) AS src`r`nWHERE src.AssetKey IS NOT NULL AND NULLIF(LTRIM(RTRIM(src.ServiceKey)), N'') IS NOT NULL;" -f $s.Name, $i, ([string]$s.Sql).Trim()))
        }
    }
    $risk = 'ServiceRisk'; $asset = 'ServiceAsset'; $mark = ''
    $member = "DELETE FROM sidata.ServiceMember WHERE CollectionId = @CollectionId;`r`nINSERT sidata.ServiceMember (CollectionId, ServiceKey, AssetKey, ServiceName, Source)`r`nSELECT @CollectionId, ServiceKey, AssetKey, ServiceName, Source FROM #mem;"
    $stamp = "UPDATE sidata.Collection SET ServicesDerivedAt = SYSUTCDATETIME() WHERE CollectionId = @CollectionId;"
    if ($Counted) { $risk = 'ServiceRiskCounted'; $asset = 'ServiceAssetCounted'; $mark = ' AND f.ExemptionId IS NULL'; $member = ''; $stamp = '' }
    # the web app's one severity order (SeverityOrder.cs): case, spaces, '-' and '_' do not matter; Medium-High counts as Medium
    $k = "LOWER(REPLACE(REPLACE(REPLACE(f.Severity, N' ', N''), N'-', N''), N'_', N''))"
    $sev = @{
        C = "CASE WHEN $k IN (N'critical', N'veryhigh') THEN 1 ELSE 0 END"
        H = "CASE WHEN $k = N'high' THEN 1 ELSE 0 END"
        M = "CASE WHEN $k IN (N'mediumhigh', N'medium', N'moderate') THEN 1 ELSE 0 END"
        L = "CASE WHEN $k = N'low' THEN 1 ELSE 0 END"
    }
    (@'
SET XACT_ABORT ON;
CREATE TABLE #m (AssetKey nvarchar(400) NOT NULL, ServiceKey nvarchar(256) NOT NULL, ServiceName nvarchar(400) NULL, Source nvarchar(32) NOT NULL, Prio int NOT NULL);
{SOURCES}
CREATE TABLE #a (AssetKey nvarchar(400) NOT NULL PRIMARY KEY, AssetName nvarchar(400) NULL, Tier tinyint NULL, Findings int NOT NULL,
                 Critical int NOT NULL, High int NOT NULL, Medium int NOT NULL, Low int NOT NULL,
                 T0 int NOT NULL, T1 int NOT NULL, T2 int NOT NULL, T3 int NOT NULL, TU int NOT NULL,
                 WeightedTotal float NULL, RiskTotal float NULL, MaxWeighted float NULL);
INSERT #a
SELECT f.AssetKey, MAX(f.AssetName), MIN(f.Tier), COUNT(*),
       SUM({C}), SUM({H}), SUM({M}), SUM({L}),
       SUM(CASE WHEN f.Tier = 0 THEN 1 ELSE 0 END), SUM(CASE WHEN f.Tier = 1 THEN 1 ELSE 0 END), SUM(CASE WHEN f.Tier = 2 THEN 1 ELSE 0 END),
       SUM(CASE WHEN f.Tier = 3 THEN 1 ELSE 0 END), SUM(CASE WHEN f.Tier IS NULL OR f.Tier > 3 THEN 1 ELSE 0 END),
       SUM(f.RiskScoreWeighted), SUM(f.RiskScore), MAX(f.RiskScoreWeighted)
FROM sidata.Finding AS f
WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NOT NULL{MARK}
GROUP BY f.AssetKey;
CREATE TABLE #mem (ServiceKey nvarchar(256) NOT NULL, AssetKey nvarchar(400) NOT NULL, ServiceName nvarchar(400) NULL, Source nvarchar(32) NOT NULL);
INSERT #mem (ServiceKey, AssetKey, ServiceName, Source)
SELECT x.ServiceKey, x.AssetKey, x.ServiceName, x.Source
FROM (SELECT m.ServiceKey, m.AssetKey, m.ServiceName, m.Source,
             ROW_NUMBER() OVER (PARTITION BY m.ServiceKey, m.AssetKey ORDER BY m.Prio, m.ServiceName) AS Rn
      FROM #m AS m) AS x
JOIN #a AS a ON a.AssetKey = x.AssetKey
WHERE x.Rn = 1;
CREATE TABLE #sa (ServiceKey nvarchar(256) NOT NULL, AssetKey nvarchar(400) NOT NULL, ServiceName nvarchar(400) NULL, Source nvarchar(32) NULL,
                  ServiceCount int NOT NULL);
WITH cnt AS (SELECT AssetKey, COUNT(*) AS N FROM #mem GROUP BY AssetKey)
INSERT #sa (ServiceKey, AssetKey, ServiceName, Source, ServiceCount)
SELECT m.ServiceKey, m.AssetKey, m.ServiceName, m.Source, cnt.N
FROM #mem AS m JOIN cnt ON cnt.AssetKey = m.AssetKey;
INSERT #sa (ServiceKey, AssetKey, ServiceName, Source, ServiceCount)
SELECT N'', a.AssetKey, NULL, NULL, 0
FROM #a AS a LEFT JOIN #mem AS m ON m.AssetKey = a.AssetKey
WHERE m.AssetKey IS NULL;
-- the service's display name: the one most of its members carry
WITH nm AS (
    SELECT ServiceKey, ServiceName, ROW_NUMBER() OVER (PARTITION BY ServiceKey ORDER BY COUNT(*) DESC, ServiceName) AS Rn
    FROM #sa WHERE ServiceName IS NOT NULL GROUP BY ServiceKey, ServiceName
), top1 AS (
    SELECT s.ServiceKey, s.AssetKey, a.AssetName, a.WeightedTotal,
           ROW_NUMBER() OVER (PARTITION BY s.ServiceKey ORDER BY CASE WHEN a.WeightedTotal IS NULL THEN 1 ELSE 0 END, a.WeightedTotal DESC, s.AssetKey) AS Rn
    FROM #sa AS s JOIN #a AS a ON a.AssetKey = s.AssetKey
), src AS (
    SELECT d.ServiceKey, STRING_AGG(CONVERT(nvarchar(200), d.Source), N', ') WITHIN GROUP (ORDER BY d.Source) AS Sources
    FROM (SELECT DISTINCT ServiceKey, Source FROM #sa WHERE Source IS NOT NULL) AS d
    GROUP BY d.ServiceKey
), agg AS (
    SELECT s.ServiceKey, COUNT(*) AS Assets, SUM(CASE WHEN s.ServiceCount > 1 THEN 1 ELSE 0 END) AS SharedAssets, SUM(a.Findings) AS Findings,
           SUM(a.WeightedTotal) AS WeightedTotal, SUM(a.WeightedTotal) / COUNT(*) AS WeightedPerAsset, SUM(a.RiskTotal) AS RiskTotal, MAX(a.MaxWeighted) AS MaxWeighted,
           SUM(a.Critical) AS Critical, SUM(a.High) AS High, SUM(a.Medium) AS Medium, SUM(a.Low) AS Low,
           SUM(a.T0) AS Tier0, SUM(a.T1) AS Tier1, SUM(a.T2) AS Tier2, SUM(a.T3) AS Tier3, SUM(a.TU) AS TierUnclassified
    FROM #sa AS s JOIN #a AS a ON a.AssetKey = s.AssetKey
    GROUP BY s.ServiceKey
)
SELECT agg.*, nm.ServiceName, top1.AssetKey AS TopAssetKey, top1.AssetName AS TopAssetName, top1.WeightedTotal AS TopAssetWeighted, src.Sources
INTO #sr
FROM agg
LEFT JOIN nm ON nm.ServiceKey = agg.ServiceKey AND nm.Rn = 1
LEFT JOIN top1 ON top1.ServiceKey = agg.ServiceKey AND top1.Rn = 1
LEFT JOIN src ON src.ServiceKey = agg.ServiceKey;
BEGIN TRAN;
DELETE FROM sidata.{RISK} WHERE CollectionId = @CollectionId;
DELETE FROM sidata.{ASSET} WHERE CollectionId = @CollectionId;
{MEMBER}
INSERT sidata.{ASSET} (CollectionId, ServiceKey, AssetKey, ServiceName, Source, AssetName, Tier, ServiceCount, Findings, Critical, High, Medium, Low, WeightedTotal, RiskTotal, MaxWeighted)
SELECT @CollectionId, s.ServiceKey, s.AssetKey, s.ServiceName, s.Source, a.AssetName, a.Tier, s.ServiceCount, a.Findings, a.Critical, a.High, a.Medium, a.Low, a.WeightedTotal, a.RiskTotal, a.MaxWeighted
FROM #sa AS s JOIN #a AS a ON a.AssetKey = s.AssetKey;
INSERT sidata.{RISK} (CollectionId, ServiceKey, ServiceName, Assets, SharedAssets, Findings, WeightedTotal, WeightedPerAsset, RiskTotal, MaxWeighted,
                           Critical, High, Medium, Low, Tier0, Tier1, Tier2, Tier3, TierUnclassified, TopAssetKey, TopAssetName, TopAssetWeighted, Sources)
SELECT @CollectionId, ServiceKey, ServiceName, Assets, SharedAssets, Findings, WeightedTotal, WeightedPerAsset, RiskTotal, MaxWeighted,
       Critical, High, Medium, Low, Tier0, Tier1, Tier2, Tier3, TierUnclassified, TopAssetKey, TopAssetName, TopAssetWeighted, Sources
FROM #sr;
DECLARE @n int = @@ROWCOUNT;
{STAMP}
COMMIT;
SELECT @n;
'@).Replace('{RISK}', $risk).Replace('{ASSET}', $asset).Replace('{MEMBER}', $member).Replace('{STAMP}', $stamp).Replace('{MARK}', $mark).Replace('{SOURCES}', ($ins -join "`r`n")).Replace('{C}', $sev.C).Replace('{H}', $sev.H).Replace('{M}', $sev.M).Replace('{L}', $sev.L)
}

function Invoke-SIDataFindingRanges {
    <#
        One statement (-Sql: @CollectionId, @After, @Upto; answers its row count) over ONE collection's FindingId range
        -Lo..-Hi, in ranges sized from their measured time and paced by the database's own load (SI-SqlPacing.ps1); every
        range is still run. Returns the rows the statement counted. The derive and the row values' fill run the same loop.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId, [long]$Lo, [long]$Hi,
          [Parameter(Mandatory)][string]$Sql, [ref]$BatchSize, [long]$TargetMs = 5000,
          # #1318 shadow: the statement answers 'n|<more>' -- n is counted, <more> of every range is added here
          [System.Collections.Generic.List[string]]$Answers)
    $done = 0L
    $size = [long]20000; if ($BatchSize -and $BatchSize.Value -gt 0) { $size = [long]$BatchSize.Value }
    $after = $Lo - 1
    $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
    # 2026-11-30 each range's size from this loop's own measurements (a part every range costs + a part per id): a statement
    # whose every range has a fixed cost no longer halves the size to its floor and stays there (Get-SIDataNextSize -Fit)
    $fit = $null; if (Get-Command -Name New-SIDataSizeFit -ErrorAction SilentlyContinue) { $fit = New-SIDataSizeFit }
    while ($after -lt $Hi) {
        if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs; if ($pace.Shrink) { $size = [Math]::Max(500L, [long][Math]::Floor($size / 2)) } }
        $upto = [Math]::Min($Hi, $after + $size)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $ans = & $Invoke $Sql @{ CollectionId = $CollectionId; After = $after; Upto = $upto } 'scalar'
        if ($null -ne $Answers) {
            $t = [string]$ans; $k = $t.IndexOf('|')
            if ($k -ge 0) { $Answers.Add($t.Substring($k + 1)); $ans = $t.Substring(0, $k) }
        }
        $done += [long]$ans
        $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
        $after = $upto
        $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 500 -Fit $fit
    }
    if ($BatchSize) { $BatchSize.Value = $size }
    $done
}

function Invoke-SIDataRowColumnsFill {
    <#
        2026-10-25 (internal, run 0e6bef53: "set-based not used: the collection carries no typed row values"): the row values
        of ONE Risk Analysis Detailed collection, BEFORE the data sync derives it -- the vulnerability step runs first and reads
        them typed. Only a collection Risk Analysis has completed (RaCompletedAt or Complete), not retired, whose RaRowsAt is
        still empty; the same expressions and rows as the derive (Get-SIDataRowColumnsSql), so the data sync then writes them
        once, not again. RaRowsAt is stamped only after the last range. NEVER THROWS: @{ Filled; Rows; Seconds; Why } --
        Filled = $false with the reason, and the reader reads the collection from DetailJson as before.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId, [long]$TargetMs = 5000,
          # #1318 SI_Data_ParseAtInsert: on = the rows Risk Analysis gave their row values when it stored them are left alone;
          # shadow = every row filled as before, those rows compared with what the insert wrote (one line to -Log)
          [string]$ParseAtInsert = (Get-SIDataParseAtInsertMode), [scriptblock]$Log)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $fillShadow = $null
    $out = { param([bool]$f, [long]$n, [string]$w) [pscustomobject]@{ Filled = $f; Rows = $n; Seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 2); Why = $w; Shadow = $fillShadow } }
    try {
        $ready = [string](& $Invoke "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'RaFillRiskFactorConsequence') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RaRowsAt') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RaCompletedAt') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL THEN 1 ELSE 0 END" @{} 'scalar')
        if ($ready -ne '1') { return (& $out $false 0 'the database does not have the row value columns yet (the updater adds them)') }
        # scalars only: every seam that runs the derive answers 'scalar' (the vulnerability step's seam has no 'reader')
        $st = [string](& $Invoke "SELECT ISNULL((SELECT CASE WHEN RaRowsAt IS NOT NULL THEN N'done' WHEN RetiredAt IS NULL AND (Status = N'Complete' OR RaCompletedAt IS NOT NULL) THEN N'ok' ELSE N'not' END FROM sidata.Collection WHERE CollectionId = CONVERT(int, @CollectionId)), N'none')" @{ CollectionId = $CollectionId } 'scalar')
        if ($st -eq 'none') { return (& $out $false 0 'the collection is not in the database') }
        if ($st -eq 'done') { return (& $out $true 0 'already filled') }
        if ($st -ne 'ok') { return (& $out $false 0 'the collection is not complete, or retired') }
        $lo = & $Invoke "SELECT MIN(FindingId) FROM sidata.Finding WHERE CollectionId = CONVERT(int, @CollectionId)" @{ CollectionId = $CollectionId } 'scalar'
        $hi = & $Invoke "SELECT MAX(FindingId) FROM sidata.Finding WHERE CollectionId = CONVERT(int, @CollectionId)" @{ CollectionId = $CollectionId } 'scalar'
        $n = 0L
        $pai = 'off'; $print = ''
        if ($ParseAtInsert -in 'shadow', 'on') {
            # the statement Risk Analysis types with in this database (its row values included): only rows typed with exactly it count
            $plan = Get-SIDataParseAtInsertPlan -Invoke $Invoke -Mode $ParseAtInsert
            if ($plan.Ready -and $plan.RowColumns -and $plan.Print) { $pai = $ParseAtInsert; $print = [string]$plan.Print }
        }
        if ($null -ne $lo -and -not ($lo -is [System.DBNull])) {
            if ($pai -eq 'shadow') {
                $ans = New-Object System.Collections.Generic.List[string]
                $sql = Get-SIDataParseAtInsertShadowSql -Body ((Get-SIDataRowColumnsSql -NoCount) + "`r`nDECLARE @n int = @@ROWCOUNT;") -Columns @($script:SIDataRowColumns.Keys) `
                    -Snapshot ('f.TypedStatement = {0}' -f (ConvertTo-SIDataPrintLiteral $print))
                $n = Invoke-SIDataFindingRanges -Invoke $Invoke -CollectionId $CollectionId -Lo ([long]$lo) -Hi ([long]$hi) -Sql $sql -TargetMs $TargetMs -Answers $ans
                $fillShadow = Get-SIDataParseAtInsertShadowSummary -Answers $ans.ToArray()
                Write-SIDataParseAtInsertShadowLine -Summary $fillShadow -What ('row values  : collection {0}, check of the row values' -f $CollectionId) -Log $Log
            } else {
                $n = Invoke-SIDataFindingRanges -Invoke $Invoke -CollectionId $CollectionId -Lo ([long]$lo) -Hi ([long]$hi) -Sql (Get-SIDataRowColumnsSql -SkipPrint $(if ($pai -eq 'on') { $print } else { '' })) -TargetMs $TargetMs
            }
        }
        $null = & $Invoke 'UPDATE sidata.Collection SET RaRowsAt = SYSUTCDATETIME() WHERE CollectionId = @CollectionId AND RaRowsAt IS NULL; SELECT 1;' @{ CollectionId = $CollectionId } 'scalar'
        & $out $true $n ''
    } catch { & $out $false 0 ('the row values could not be filled: ' + $_.Exception.Message) }
}

# ------------------------------------------------------------------------------------------------------------------
#  THE RISK SCORE'S PARTS AS COLUMNS (2026-10-29; owner: "it should be possible to see the Risk Score calculations as
#  columns"). Risk Analysis writes every part of a finding's score on its row (Calculate-RiskScore, RA-RiskScore.ps1);
#  this copies them into typed columns of sidata.Finding (sql/si-data-schema.sql, "THE RISK SCORE'S PARTS AS COLUMNS"), so
#  the views show, sort and filter them without reading the row's JSON. The SAME rule as the web app's explained score
#  (RiskExplanation.SideOf): a number is the value trimmed and read invariant (empty = none); a side whose base was recorded
#  lists its factors with their points ("Name=n;..."), an older side's base is its score minus its factors' points (none =
#  0) and lists the factors by name. Nothing else is worked out: the values are Risk Analysis's own.
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataRiskPartsReadySql {
    <# 1 = the database has the risk score's parts columns and the collection's stamp. #>
    "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'RiskAssetDerived') IS NOT NULL AND COL_LENGTH('sidata.Finding', 'RiskWeightBy') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RiskPartsAt') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RiskPartsUpto') IS NOT NULL THEN 1 ELSE 0 END"
}

function Test-SIDataRiskPartsReady {
    <# $true when the database has the columns; never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try { return ([string](& $Invoke (Get-SIDataRiskPartsReadySql) @{} 'scalar') -eq '1') } catch { return $false }
}

function Get-SIDataRiskPartsNumberExpr {
    <#
        PURE. A number as the explained score reads it: the text trimmed of white space, read as a float; empty or not a
        number = NULL. A text longer than 400 characters is no number (SQL Server refuses TRY_CONVERT of a very long text
        with an error instead of NULL -- a fill must never fail on one odd row).
    #>
    param([Parameter(Mandatory)][string]$Text)
    "CASE WHEN LEN($Text) <= 400 THEN TRY_CONVERT(float, NULLIF(TRIM(CHAR(9) + CHAR(10) + CHAR(13) + CHAR(32) FROM $Text), N'')) END"
}

function Get-SIDataRiskPartsSql {
    <#
        ONE FindingId range (@CollectionId, @After < FindingId <= @Upto) of sidata.Finding: the risk score's parts from the
        row's JSON, parsed once per row. Every row of the range is written (a row without JSON gets no parts and its sides
        marked worked out, as the explained score shows it). Idempotent. Answers the rows written.
        -Progress: also records the range's end on the collection (sidata.Collection.RiskPartsUpto) in the same batch, so a
        fill stopped by its time budget goes on from there.
    #>
    param([switch]$Progress,
          # #1480 the rows it works on instead of the FindingId range (the scoped re-derive: the moved findings); '' = the range
          [string]$RowFilter = '')
    $n = { param($t) Get-SIDataRiskPartsNumberExpr -Text $t }
    $prog = if ($Progress) { "`r`nUPDATE sidata.Collection SET RiskPartsUpto = @Upto WHERE CollectionId = @CollectionId;" } else { '' }
    $where = if ($RowFilter) { $RowFilter } else { 'f.CollectionId = CONVERT(int, @CollectionId) AND f.FindingId > CONVERT(bigint, @After) AND f.FindingId <= CONVERT(bigint, @Upto)' }
    @"
SET NOCOUNT ON;
UPDATE f SET
    RiskAssetSide    = p.ASide,
    RiskAssetPoints  = p.APoints,
    RiskAssetBase    = CASE WHEN p.ABase IS NOT NULL THEN p.ABase WHEN p.ASide IS NOT NULL THEN p.ASide - ISNULL(p.APoints, 0) END,
    RiskAssetDerived = CASE WHEN p.ABase IS NOT NULL THEN 0 ELSE 1 END,
    RiskAssetFactors = (SELECT CASE WHEN DATALENGTH(x.v) > 0 THEN x.v END FROM (SELECT CASE WHEN p.ABase IS NOT NULL THEN j.ci ELSE j.cn END AS v) AS x),
    RiskVulnSide     = p.VSide,
    RiskVulnPoints   = p.VPoints,
    RiskVulnBase     = CASE WHEN p.VBase IS NOT NULL THEN p.VBase WHEN p.VSide IS NOT NULL THEN p.VSide - ISNULL(p.VPoints, 0) END,
    RiskVulnDerived  = CASE WHEN p.VBase IS NOT NULL THEN 0 ELSE 1 END,
    RiskVulnFactors  = (SELECT CASE WHEN DATALENGTH(x.v) > 0 THEN x.v END FROM (SELECT CASE WHEN p.VBase IS NOT NULL THEN j.pi ELSE j.pn END AS v) AS x),
    RiskWeightPct    = p.Weight,
    RiskWeightBy     = CASE WHEN DATALENGTH(j.wb) > 0 THEN LEFT(j.wb, 1000) END
FROM sidata.Finding AS f
OUTER APPLY OPENJSON(CASE WHEN ISJSON(f.DetailJson) = 1 THEN f.DetailJson END) WITH (
    cb nvarchar(max) N'$.RiskConsequenceBase', cs nvarchar(max) N'$.RiskConsequenceScore', cp nvarchar(max) N'$.RiskFactor_Consequence',
    ci nvarchar(max) N'$.RiskFactor_Consequence_Impacts', cn nvarchar(max) N'$.RiskFactor_Consequence_Detailed',
    pb nvarchar(max) N'$.RiskProbabilityBase', ps nvarchar(max) N'$.RiskProbabilityScore', pp nvarchar(max) N'$.RiskFactor_Probability',
    pi nvarchar(max) N'$.RiskFactor_Probability_Impacts', pn nvarchar(max) N'$.RiskFactor_Probability_Detailed',
    w nvarchar(max) N'$.RiskScore_Weight_Factor', wb nvarchar(max) N'$.RiskScore_Weight_Detailed') AS j
CROSS APPLY (SELECT $(& $n 'j.cb') AS ABase, $(& $n 'j.cs') AS ASide, $(& $n 'j.cp') AS APoints,
                    $(& $n 'j.pb') AS VBase, $(& $n 'j.ps') AS VSide, $(& $n 'j.pp') AS VPoints,
                    $(& $n 'j.w') AS Weight) AS p
WHERE $where;
DECLARE @n bigint = @@ROWCOUNT;$prog
SELECT @n;
"@
}

function Get-SIDataRiskPartsStampSql {
    <# The collection carries the parts on every row (@Upto: its last FindingId). #>
    'UPDATE sidata.Collection SET RiskPartsAt = SYSUTCDATETIME(), RiskPartsUpto = CONVERT(bigint, @Upto) WHERE CollectionId = CONVERT(int, @CollectionId); SELECT 1;'
}

function Get-SIDataRiskPartsPendingSql {
    <# The complete collections (rows not removed) whose rows do not all carry the parts yet, newest first, with how far a fill came.
       3.1.66 S0-6: within the build scope (SI-DataBuildRule.ps1) -- the run's newest collection gets its parts with its derive, the
       older ones are the idle mode's backfill. #>
    $scope = ''; if (Get-Command -Name Get-SIDataBuildScope -ErrorAction SilentlyContinue) { if ((Get-SIDataBuildScope) -ne 'all') { $scope = Get-SIDataBuildFilter -Alias 'c' } }
    @"
SELECT c.CollectionId, c.RiskPartsUpto AS Upto,
       (SELECT MIN(f.FindingId) FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId) AS Lo,
       (SELECT MAX(f.FindingId) FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId) AS Hi
FROM sidata.Collection AS c
WHERE c.Status = N'Complete' AND c.RiskPartsAt IS NULL AND c.RetiredAt IS NULL$scope
ORDER BY c.CollectionTime DESC;
"@
}

function Invoke-SIDataRiskPartsBackfill {
    <#
        The collections stored before the parts were columns get them: complete collections without RiskPartsAt, NEWEST
        FIRST, in FindingId ranges sized from their measured time and paced by the database's load, within -BudgetSeconds
        per run (the owner: 20 minutes); each range records how far it came (RiskPartsUpto), so the next run goes on from
        there; a collection is stamped (RiskPartsAt) only after its last range. -DryRun: says what it would do. NEVER THROWS:
        @{ Ready; Collections (stamped this run); Rows; Pending (left for the next run); Seconds; Error }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log, [int]$BudgetSeconds = 1200, [long]$TargetMs = 5000, [switch]$DryRun)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $res = [ordered]@{ Ready = $false; Collections = 0; Rows = 0L; Pending = 0; Seconds = 0; Error = '' }
    try {
        if (-not (Test-SIDataRiskPartsReady -Invoke $Invoke)) {
            & $Log 'INFO' 'score parts : the database does not have the risk score''s part columns yet -- the next update adds them; until then the views show the parts empty.'
            return [pscustomobject]$res
        }
        $res.Ready = $true
        # ASSIGNED first, then enumerated: the seam answers a reader as ONE list (', rows') -- @(& ...) would hold the list as one item
        $pendRaw = & $Invoke (Get-SIDataRiskPartsPendingSql) @{} 'reader'
        $pending = @(@($pendRaw) | Where-Object { $_ })
        $res.Pending = $pending.Count
        if ($pending.Count -eq 0) { & $Log 'INFO' 'score parts : every collection carries the risk score''s parts.'; return [pscustomobject]$res }
        if ($DryRun) { & $Log 'INFO' ("score parts : {0} collection(s) would get the risk score's parts; nothing is written." -f $pending.Count); return [pscustomobject]$res }
        $sql = Get-SIDataRiskPartsSql -Progress
        $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue)
        $size = [long]20000; $lastMs = 0L
        foreach ($c in $pending) {
            if ($clock.Elapsed.TotalSeconds -ge $BudgetSeconds) { break }
            $cid = [int]$c['CollectionId']
            $hasRows = $null -ne $c['Lo'] -and -not ($c['Lo'] -is [System.DBNull])
            $hi = if ($hasRows) { [long]$c['Hi'] } else { 0L }
            $after = if ($hasRows) { [long]$c['Lo'] - 1 } else { 0L }
            if ($hasRows -and $null -ne $c['Upto'] -and -not ($c['Upto'] -is [System.DBNull]) -and [long]$c['Upto'] -gt $after) { $after = [long]$c['Upto'] }
            while ($hasRows -and $after -lt $hi) {
                if ($clock.Elapsed.TotalSeconds -ge $BudgetSeconds) { break }
                if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs; if ($pace.Shrink) { $size = [Math]::Max(500L, [long][Math]::Floor($size / 2)) } }
                $upto = [Math]::Min($hi, $after + $size)
                $sw = [Diagnostics.Stopwatch]::StartNew()
                $res.Rows += [long](& $Invoke $sql @{ CollectionId = $cid; After = $after; Upto = $upto } 'scalar')
                $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
                $after = $upto
                $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 500
            }
            if ($hasRows -and $after -lt $hi) { break }
            $null = & $Invoke (Get-SIDataRiskPartsStampSql) @{ CollectionId = $cid; Upto = $hi } 'scalar'
            $res.Collections++
        }
        $res.Pending = $pending.Count - $res.Collections
        $res.Seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1)
        if ($res.Pending -gt 0) {
            & $Log 'OK' ("score parts : {0} earlier collection(s) got the risk score's parts ({1} finding row(s), {2} s); {3} more follow on the next run(s) -- the time this run may spend on it is used." -f $res.Collections, $res.Rows, $res.Seconds, $res.Pending)
        } else {
            & $Log 'OK' ("score parts : {0} earlier collection(s) got the risk score's parts ({1} finding row(s), {2} s)." -f $res.Collections, $res.Rows, $res.Seconds)
        }
    } catch {
        $res.Error = $_.Exception.Message
        & $Log 'WARN' ("score parts : the risk score's parts of earlier collections were not all written this run -- {0}. The next run goes on from where this one stopped." -f $_.Exception.Message)
    }
    [pscustomobject]$res
}

function Get-SIDataSummaryRiskPartsReadySql {
    <# 1 = sidata.SummaryRow has the risk score's parts columns and the whole row (RowJson). #>
    "SELECT CASE WHEN COL_LENGTH('sidata.SummaryRow', 'RiskAssetDerived') IS NOT NULL AND COL_LENGTH('sidata.SummaryRow', 'RiskVulnFactors') IS NOT NULL AND COL_LENGTH('sidata.SummaryRow', 'RowJson') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataSummaryRiskPartsSql {
    <#
        ONE batch (@Batch rows) of Summary rows without the risk score's parts: the base and the factors with their points
        from the whole row (RowJson, written by Risk Analysis) where it carries the base; else -- a row loaded without it --
        the base worked out as the side's score minus its factors' points and the factors by name, from the row's own columns
        (the same rule as the findings, Get-SIDataRiskPartsSql). The sides' scores and points stay the row's own columns.
        Answers the rows written; the caller repeats until 0.
        -NewestOnly (3.1.68 part 2, RUN-WEIGHT-1): only the rows of the newest Summary collection (its CollectionTime, the key's
        lead) -- what a run may write; the earlier rows are the idle mode's backfill.
    #>
    param([switch]$NewestOnly)
    $n = { param($t) Get-SIDataRiskPartsNumberExpr -Text $t }
    $only = if ($NewestOnly) { ' AND s.CollectionTime = (SELECT MAX(x.CollectionTime) FROM sidata.SummaryRow AS x)' } else { '' }
    @"
SET NOCOUNT ON;
UPDATE TOP (CONVERT(int, @Batch)) s SET
    RiskAssetBase    = CASE WHEN p.ABase IS NOT NULL THEN p.ABase WHEN s.RiskConsequenceScore IS NOT NULL THEN s.RiskConsequenceScore - ISNULL(s.RiskFactorConsequence, 0) END,
    RiskAssetDerived = CASE WHEN p.ABase IS NOT NULL THEN 0 ELSE 1 END,
    RiskAssetFactors = (SELECT CASE WHEN DATALENGTH(x.v) > 0 THEN x.v END FROM (SELECT CASE WHEN p.ABase IS NOT NULL THEN j.ci ELSE s.RiskFactorConsequenceDetailed END AS v) AS x),
    RiskVulnBase     = CASE WHEN p.VBase IS NOT NULL THEN p.VBase WHEN s.RiskProbabilityScore IS NOT NULL THEN s.RiskProbabilityScore - ISNULL(s.RiskFactorProbability, 0) END,
    RiskVulnDerived  = CASE WHEN p.VBase IS NOT NULL THEN 0 ELSE 1 END,
    RiskVulnFactors  = (SELECT CASE WHEN DATALENGTH(x.v) > 0 THEN x.v END FROM (SELECT CASE WHEN p.VBase IS NOT NULL THEN j.pi ELSE s.RiskFactorProbabilityDetailed END AS v) AS x)
FROM sidata.SummaryRow AS s
OUTER APPLY OPENJSON(CASE WHEN ISJSON(s.RowJson) = 1 THEN s.RowJson END) WITH (
    cb nvarchar(max) N'$.RiskConsequenceBase', ci nvarchar(max) N'$.RiskFactor_Consequence_Impacts',
    pb nvarchar(max) N'$.RiskProbabilityBase', pi nvarchar(max) N'$.RiskFactor_Probability_Impacts') AS j
CROSS APPLY (SELECT $(& $n 'j.cb') AS ABase, $(& $n 'j.pb') AS VBase) AS p
WHERE s.RiskAssetDerived IS NULL$only;
SELECT @@ROWCOUNT;
"@
}

function Invoke-SIDataSummaryRiskParts {
    <#
        The Summary rows (new and earlier) get the risk score's parts, in batches, within -BudgetSeconds (the rest on the next
        run). NEVER THROWS: @{ Ready; Rows; Error }.
    #>
    # -NewestOnly (3.1.68 part 2, RUN-WEIGHT-1): the newest Summary collection's rows only -- also whenever the build scope is
    # 'newest' (the run); the earlier rows are the data sync's idle mode's backfill (any other scope)
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$Log, [int]$BudgetSeconds = 300, [int]$Batch = 20000, [switch]$DryRun, [switch]$NewestOnly,
          # -StopNow (the idle mode): asked before every batch ('' = go on)
          [scriptblock]$StopNow)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $res = [ordered]@{ Ready = $false; Rows = 0L; Error = '' }
    try {
        if ([string](& $Invoke (Get-SIDataSummaryRiskPartsReadySql) @{} 'scalar') -ne '1') { return [pscustomobject]$res }
        $res.Ready = $true
        if ($DryRun) { return [pscustomobject]$res }
        $newest = [bool]$NewestOnly -or ((Get-Command -Name Get-SIDataBuildScope -ErrorAction SilentlyContinue) -and (Get-SIDataBuildScope) -eq 'newest')
        $clock = [Diagnostics.Stopwatch]::StartNew(); $sql = Get-SIDataSummaryRiskPartsSql -NewestOnly:$newest
        while ($clock.Elapsed.TotalSeconds -lt $BudgetSeconds) {
            if ($StopNow) { $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'stop' }; if ($w) { break } }
            $n = [long](& $Invoke $sql @{ Batch = $Batch } 'scalar')
            $res.Rows += $n
            if ($n -lt $Batch) { break }
        }
        if ($res.Rows -gt 0) { & $Log 'OK' ("score parts : {0} Summary row(s) got the risk score's parts" -f $res.Rows) }
    } catch {
        $res.Error = $_.Exception.Message
        & $Log 'WARN' ("score parts : the risk score's parts of the Summary rows were not all written this run -- {0}. Tried again on the next run." -f $_.Exception.Message)
    }
    [pscustomobject]$res
}

function Invoke-SIDataDeriveCollection {
    <#
        Fills the views' columns of ONE collection in FindingId ranges sized from their measured time, then its
        aggregates and DerivedAt. -Services (#255): also the CMDB columns, then the service membership and its aggregates.
        Returns @{ CollectionId; Findings; Facets; Services } (Services = $null without -Services).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId, [ref]$BatchSize, [long]$TargetMs = 5000, [switch]$Services,
          # #590 also the finding's fix columns (the database carries them: Get-SIDataFixSchemaCheckSql)
          [switch]$Fix,
          # the facets' progress lines (Invoke-SIDataFacet)
          [scriptblock]$Log,
          # #1318 SI_Data_ParseAtInsert: off | shadow (every row derived, compared with what the insert wrote) | on (the rows
          # Risk Analysis typed when it stored them, with this derive's switch set, are left alone)
          [string]$ParseAtInsert = (Get-SIDataParseAtInsertMode))
    $bRaw = & $Invoke (Get-SIDataFindingBoundsSql) @{ CollectionId = $CollectionId } 'reader'
    $b = @($bRaw) | Select-Object -First 1
    $done = 0L
    # #834 the Risk Analysis row's Category travels with the derive when the database has its column (the updater adds it)
    $cat = $false
    try { $cat = ([string](& $Invoke "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'RaCategory') IS NOT NULL THEN 1 ELSE 0 END" @{} 'scalar') -eq '1') } catch { $cat = $false }
    # #830 / #834 the row values the readers read on every finding, when the database has their columns (the updater adds them)
    $rowCols = $false
    try { $rowCols = ([string](& $Invoke "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'RaFillRiskFactorConsequence') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RaRowsAt') IS NOT NULL THEN 1 ELSE 0 END" @{} 'scalar') -eq '1') } catch { $rowCols = $false }
    # 2026-10-25 the vulnerability step (before the data sync) already filled this collection's row values with the same
    # expressions (Invoke-SIDataRowColumnsFill, RaRowsAt set): written once, not again -- only rows carried in since get them
    $rowsDone = $false; $carriedCol = $false
    if ($rowCols) {
        try { $rowsDone = ([string](& $Invoke "SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.Collection WHERE CollectionId = @CollectionId AND RaRowsAt IS NOT NULL) THEN 1 ELSE 0 END" @{ CollectionId = $CollectionId } 'scalar') -eq '1') } catch { $rowsDone = $false }
        try { $carriedCol = ([string](& $Invoke "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'CarriedFrom') IS NOT NULL THEN 1 ELSE 0 END" @{} 'scalar') -eq '1') } catch { $carriedCol = $false }
    }
    # #1273 the database has the one-parse derive's columns: every typed column (and the risk score's parts) from ONE read of
    # each row, in one statement per range; else the statements as before
    $typed = $false
    try { $typed = ([string](& $Invoke (Get-SIDataTypedReadySql) @{} 'scalar') -eq '1') } catch { $typed = $false }
    $partsReady = Test-SIDataRiskPartsReady -Invoke $Invoke
    $hasRows = [bool]($b -and $null -ne $b['Lo'] -and -not ($b['Lo'] -is [System.DBNull]))
    # #1318 parse at insert: only with the one-parse derive and the mark column; else exactly as before
    $pai = 'off'; $mask = 0; $print = ''; $typedRows = 0L; $shadow = $null
    if ($typed -and $ParseAtInsert -in 'shadow', 'on') {
        $paiReady = $false
        try { $paiReady = ([string](& $Invoke (Get-SIDataParseAtInsertReadySql) @{} 'scalar') -eq '1') } catch { $paiReady = $false }
        if ($paiReady) {
            $pai = $ParseAtInsert
            $mask = Get-SIDataTypedMask -Services:$Services -Fix:$Fix -Category:$cat -RowColumns:$rowCols -RiskParts:$partsReady
            # the EXACT statement this derive would write with: a row counts as typed only when its fingerprint is this one
            $print = Get-SIDataTypedFingerprint -Services:$Services -Fix:$Fix -Category:$cat -RowColumns:$rowCols -RiskParts:$partsReady
            $typedRows = [long](& $Invoke ("SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = @CollectionId AND TypedStatement IS NOT NULL AND TypedStatement = {0}" -f (ConvertTo-SIDataPrintLiteral $print)) @{ CollectionId = $CollectionId } 'scalar')
        }
    }
    if ($typed) {
        # the facets read the typed columns only once every range wrote them: cleared now, stamped after the last range
        $null = & $Invoke 'UPDATE sidata.Collection SET TypedAt = NULL WHERE CollectionId = @CollectionId AND TypedAt IS NOT NULL; SELECT 1;' @{ CollectionId = $CollectionId } 'scalar'
        $tp = @{ Services = $Services; Fix = $Fix; Category = $cat; RiskParts = $partsReady }
        if ($rowsDone) { $tp.CarriedRowColumns = $carriedCol } else { $tp.RowColumns = $rowCols }
        if ($pai -eq 'on') { $tp.SkipPrint = $print }
        if ($pai -eq 'shadow') {
            # every row derived as before; the rows the insert typed with this switch set are compared column by column
            $cols = Get-SIDataDeriveTypedSql -Services:$Services -Fix:$Fix -Category:$cat -RowColumns:$rowCols -RiskParts:$partsReady -ColumnsOnly
            $sql = Get-SIDataParseAtInsertShadowSql -Body (Get-SIDataDeriveTypedSql @tp -NoAnswer) -Columns $cols -Snapshot ("f.TypedStatement = {0}" -f (ConvertTo-SIDataPrintLiteral $print))
            $shadow = New-Object System.Collections.Generic.List[string]
        } else {
            $sql = Get-SIDataDeriveTypedSql @tp
        }
    } else {
        $sql = if ($rowsDone) { Get-SIDataDeriveFindingSql -Services:$Services -Fix:$Fix -Category:$cat -CarriedRowColumns:$carriedCol }
               else { Get-SIDataDeriveFindingSql -Services:$Services -Fix:$Fix -Category:$cat -RowColumns:$rowCols }
    }
    # on: every row of the collection was typed when Risk Analysis stored it -- no range has anything left to do
    $allTyped = $false
    if ($pai -eq 'on' -and $hasRows -and $typedRows -gt 0) {
        $allRows = [long](& $Invoke 'SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = @CollectionId' @{ CollectionId = $CollectionId } 'scalar')
        $allTyped = $typedRows -ge $allRows
    }
    if ($hasRows -and -not $allTyped) {
        $rg = @{ Invoke = $Invoke; CollectionId = $CollectionId; Lo = [long]$b['Lo']; Hi = [long]$b['Hi']; Sql = $sql; TargetMs = $TargetMs }
        if ($BatchSize) { $rg.BatchSize = $BatchSize }
        if ($null -ne $shadow) { $rg.Answers = $shadow }
        $done = Invoke-SIDataFindingRanges @rg
    }
    $shadowSum = $null
    if ($null -ne $shadow) {
        $shadowSum = Get-SIDataParseAtInsertShadowSummary -Answers $shadow.ToArray()
        Write-SIDataParseAtInsertShadowLine -Summary $shadowSum -What ('views       : collection {0}, check of the view values' -f $CollectionId) -Log $Log
    } elseif ($pai -eq 'on' -and $Log) {
        & $Log 'INFO' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'views       : collection {0}: {1} finding row(s) got their view values when Risk Analysis stored them; {2} more were worked out here', $CollectionId, $typedRows, $done))
    }
    # #830 / #834 every range carried the row values: the readers read this collection from its typed columns from now on
    if ($rowCols -and -not $rowsDone) { $null = & $Invoke 'UPDATE sidata.Collection SET RaRowsAt = SYSUTCDATETIME() WHERE CollectionId = @CollectionId; SELECT 1;' @{ CollectionId = $CollectionId } 'scalar' }
    # the risk score's parts as columns, when the database has them (the updater adds them): every row, then the stamp --
    # #1273 already written by the one-parse derive above (the same statement), else in a pass of their own as before
    if ($partsReady) {
        $hiPart = 0L
        if ($hasRows) {
            $hiPart = [long]$b['Hi']
            if (-not $typed) {
                $parts = @{ Invoke = $Invoke; CollectionId = $CollectionId; Sql = (Get-SIDataRiskPartsSql); TargetMs = $TargetMs; Lo = [long]$b['Lo']; Hi = [long]$b['Hi'] }
                $null = Invoke-SIDataFindingRanges @parts
            }
        }
        $null = & $Invoke (Get-SIDataRiskPartsStampSql) @{ CollectionId = $CollectionId; Upto = $hiPart } 'scalar'
    }
    # #1273 every row carries DetailIsJson / ViewComponent and the fix columns: the facets (and the counted twin later) read them
    $typedFacets = $false
    if ($typed -and $Fix) {
        $null = & $Invoke 'UPDATE sidata.Collection SET TypedAt = SYSUTCDATETIME() WHERE CollectionId = @CollectionId; SELECT 1;' @{ CollectionId = $CollectionId } 'scalar'
        $typedFacets = $true
    }
    # the facet aggregate in FindingId ranges (a large collection's one statement ran past the SQL limit)
    $fsz = [long]0
    $facets = Invoke-SIDataFacet -Invoke $Invoke -CollectionId $CollectionId -FixColumn:$Fix -Typed:$typedFacets -BatchSize ([ref]$fsz) -TargetMs $TargetMs -Log $Log
    $svc = $null
    if ($Services) { $svc = [int](Invoke-SIDataServices -Invoke $Invoke -CollectionId $CollectionId -Log $Log) }
    [pscustomobject]@{ CollectionId = $CollectionId; Findings = $done; Facets = $facets; Services = $svc; ParseAtInsert = $pai; TypedAtInsert = $typedRows; Shadow = $shadowSum }
}

# ------------------------------------------------------------------------------------------------------------------
#  THE COLLECTION'S AGGREGATES IN RANGES (2026-10-29): the day's totals, the services and the departments of a collection
#  -- and their counted twins (the exempted step) -- ran as ONE statement over every finding of the collection: at the
#  large installs past the SQL limit ("Invoke-SIDataExemptedVariants ... Timeout expired"). On a real database's seam they
#  now run on ONE connection (mode 'session'): the findings are read a FindingId range at a time (the clustered key) into
#  a #temp table of partial counts per group and asset, those are folded a range of asset keys at a time (every row of an
#  asset in one range, so a distinct count of assets adds up exactly), and only the collection's aggregate rows are
#  replaced, in one short transaction. Nothing is written to the database before that transaction, so a run that stops
#  part-way leaves the aggregate as it was and the next run makes it again. Counts and highest values are the one
#  statement's exactly; a sum of scores (float) may differ in its last digits only (the order of the additions -- the one
#  statement's own sum varies with its plan the same way). Every range is its own command, measured and logged.
# ------------------------------------------------------------------------------------------------------------------

function Test-SIDataSessionRangedSeam {
    <# PURE. A real database's seam that runs several batches on one connection and the heavy steps in ranges. #>
    param($Invoke)
    [bool]($null -ne $Invoke -and $Invoke.PSObject.Properties['SISqlSession'] -and $Invoke.SISqlSession -and $Invoke.PSObject.Properties['SISqlRanged'] -and $Invoke.SISqlRanged)
}

function ConvertTo-SIDataSqlText {
    <# PURE. A value as a T-SQL text literal (N'...', quotes doubled); NULL for $null. A batch of a session takes no parameters. #>
    param([AllowNull()]$Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return 'NULL' }
    "N'" + ([string]$Value).Replace("'", "''") + "'"
}

function Invoke-SIDataSessionIdRanges {
    <# In a session (-Run): -Text for every FindingId range of collection -CollectionId ({AFTER} / {UPTO} replaced), sized
       from the measured time of the one before; one log line per range. Answers the ranges run. #>
    param([Parameter(Mandatory)][scriptblock]$Run, [Parameter(Mandatory)][int]$CollectionId, [Parameter(Mandatory)][string]$Text, [string]$What = 'ranges',
          [long]$FirstSize = 50000, [long]$TargetMs = 5000, [scriptblock]$Log)
    $b = @(& $Run ('SELECT ISNULL(MIN(FindingId), 0) AS Lo, ISNULL(MAX(FindingId), -1) AS Hi FROM sidata.Finding WHERE CollectionId = {0};' -f $CollectionId) 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
    $after = [long]$b['Lo'] - 1; $hi = [long]$b['Hi']; $size = [Math]::Max(1L, $FirstSize); $i = 0
    while ($after -lt $hi) {
        $upto = [long][Math]::Min([double]$hi, [double]$after + [double]$size)
        $sw = [Diagnostics.Stopwatch]::StartNew()
        & $Run ($Text.Replace('{AFTER}', [string]$after).Replace('{UPTO}', [string]$upto)) 'none'
        $i++
        if ($Log) { & $Log 'INFO' ('{0} -- findings range {1} (ids {2:N0}-{3:N0}) -- {4:N1} s' -f $What, $i, ($after + 1), $upto, ($sw.ElapsedMilliseconds / 1000.0)) }
        $after = $upto
        $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 1
    }
    $i
}

function Invoke-SIDataSessionKeyRanges {
    <# In a session (-Run): -Text for every range of the text key -Column of the #temp table -Table ({PRED} replaced by the range's
       predicate, its bounds as literals; every row of one key value in one range), then once for the rows without a key
       ({PRED} = ' AND <column> IS NULL'). Sized from the measured time of the one before; one log line per range. #>
    param([Parameter(Mandatory)][scriptblock]$Run, [Parameter(Mandatory)][string]$Table, [Parameter(Mandatory)][string]$Column, [Parameter(Mandatory)][string]$Text,
          [string]$What = 'ranges', [long]$FirstTake = 20000, [long]$TargetMs = 5000, [scriptblock]$Log)
    $take = [Math]::Max(1L, $FirstTake); $lo = $null; $i = 0
    while ($true) {
        $lop = ''; if ($null -ne $lo) { $lop = (' AND {0} > {1}' -f $Column, (ConvertTo-SIDataSqlText $lo)) }
        $b = @(& $Run ('SELECT MAX(x.k) AS Hi, COUNT_BIG(*) AS N FROM (SELECT TOP ({0}) {1} AS k FROM {2} WHERE {1} IS NOT NULL{3} ORDER BY {1}) AS x;' -f $take, $Column, $Table, $lop) 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
        $hi = $b['Hi']; $n = [long]$b['N']
        if ($n -eq 0 -or $null -eq $hi) { break }
        $last = $n -lt $take
        $pred = (' AND {0} IS NOT NULL' -f $Column) + $lop
        if (-not $last) { $pred += (' AND {0} <= {1}' -f $Column, (ConvertTo-SIDataSqlText $hi)) }
        $i++
        $sw = [Diagnostics.Stopwatch]::StartNew()
        & $Run ($Text.Replace('{PRED}', $pred)) 'none'
        if ($Log) { & $Log 'INFO' ('{0} -- assets range {1} -- {2:N1} s' -f $What, $i, ($sw.ElapsedMilliseconds / 1000.0)) }
        if ($last) { break }
        $lo = [string]$hi
        $take = Get-SIDataNextSize -Current $take -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 1
    }
    & $Run ($Text.Replace('{PRED}', (' AND {0} IS NULL' -f $Column))) 'none'
    $i
}

function Invoke-SIDataFindingDaily {
    <#
        The day's aggregate (Get-SIDataFindingDailySql; -Counted: its counted twin) -- on a real database's seam in ranges (see
        above), any other seam the one statement. -Day: 'yyyy-MM-dd'. Answers the day's rows written (as the statement).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Day, [switch]$Counted, [scriptblock]$Log,
          [long]$FirstSize = 50000, [long]$TargetMs = 5000)
    if (-not (Test-SIDataSessionRangedSeam $Invoke)) { return [int](& $Invoke (Get-SIDataFindingDailySql -Counted:$Counted) @{ Day = $Day } 'scalar') }
    if ($Invoke.PSObject.Properties['SIRangeFirstTake'] -and [long]$Invoke.SIRangeFirstTake -gt 0) { $FirstSize = [long]$Invoke.SIRangeFirstTake }
    if ($Day -notmatch '^\d{4}-\d{2}-\d{2}$') { throw ("the day of the day's totals is not a date ('{0}')" -f $Day) }
    $table = 'FindingDaily'; $mark = ''; $assets = 'AssetDaily'
    if ($Counted) { $table = 'FindingDailyCounted'; $mark = ' AND f.ExemptionId IS NULL'; $assets = 'AssetDailyCounted' }
    $what = $(if ($Counted) { "v3 model    : the day's totals without exempted findings ($Day)" } else { "v3 model    : the day's totals ($Day)" })
    $onSession = {
        param($Run)
        $c = @(& $Run @"
SET NOCOUNT ON;
DECLARE @d date = '$Day';
DECLARE @c int = (SELECT TOP (1) CollectionId FROM sidata.Collection
                  WHERE Kind = 'Detailed' AND Status = 'Complete' AND CollectionTime >= @d AND CollectionTime < DATEADD(day, 1, @d)
                  ORDER BY CollectionTime DESC);
DECLARE @gone int = 0;
IF @c IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL
    EXEC sp_executesql N'SELECT @g = COUNT(*) FROM sidata.Collection WHERE CollectionId = @c AND RetiredAt IS NOT NULL', N'@c int, @g int OUTPUT', @c = @c, @g = @gone OUTPUT;
SELECT @c AS C, @gone AS Gone;
"@ 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })[0]
        # #717: the day's collection had its finding rows removed by the retention -- its stored day totals are kept
        if ([int]$c['Gone'] -gt 0) { return 0 }
        $cid = $c['C']
        & $Run @'
SELECT TOP (0) f.CiLifecycle AS Lc, f.Tier, ISNULL(f.Severity, '') AS Sev, ISNULL(f.SecurityDomain, '') AS Dom, ISNULL(f.ReportName, '') AS Rep, f.AssetKey,
       COUNT_BIG(*) AS Findings, SUM(f.RiskScore) AS ScoreSum, MAX(f.RiskScore) AS ScoreMax
INTO #dp FROM sidata.Finding AS f GROUP BY f.CiLifecycle, f.Tier, ISNULL(f.Severity, ''), ISNULL(f.SecurityDomain, ''), ISNULL(f.ReportName, ''), f.AssetKey;
CREATE CLUSTERED INDEX CX_dp ON #dp (AssetKey);
SELECT TOP (0) Lc, Tier, Sev, Dom, Rep, Findings, CONVERT(bigint, 0) AS Assets, ScoreSum, ScoreMax INTO #dr FROM #dp;
-- (the CUBE's rolled-up cells carry NULL in every column: all of them may be empty here)
CREATE TABLE #da (G int NOT NULL, Tier tinyint NULL, Sev nvarchar(30) COLLATE DATABASE_DEFAULT NULL, Dom nvarchar(128) COLLATE DATABASE_DEFAULT NULL, Rep nvarchar(256) COLLATE DATABASE_DEFAULT NULL, Lc nvarchar(16) COLLATE DATABASE_DEFAULT NULL, Assets bigint NOT NULL);
'@ 'none'
        if ($null -ne $cid) {
            $null = Invoke-SIDataSessionIdRanges -Run $Run -CollectionId ([int]$cid) -What $what -Log $Log -FirstSize $FirstSize -TargetMs $TargetMs -Text @"
INSERT #dp (Lc, Tier, Sev, Dom, Rep, AssetKey, Findings, ScoreSum, ScoreMax)
SELECT f.CiLifecycle, f.Tier, ISNULL(f.Severity, ''), ISNULL(f.SecurityDomain, ''), ISNULL(f.ReportName, ''), f.AssetKey, COUNT_BIG(*), SUM(f.RiskScore), MAX(f.RiskScore)
FROM sidata.Finding AS f
WHERE f.CollectionId = $([int]$cid) AND f.FindingId > {AFTER} AND f.FindingId <= {UPTO}$mark
GROUP BY f.CiLifecycle, f.Tier, ISNULL(f.Severity, ''), ISNULL(f.SecurityDomain, ''), ISNULL(f.ReportName, ''), f.AssetKey;
"@
            # assets never span two asset ranges: their distinct counts add up -- per group, and per cell of the CUBE
            $null = Invoke-SIDataSessionKeyRanges -Run $Run -Table '#dp' -Column 'AssetKey' -What $what -Log $Log -TargetMs $TargetMs -Text @'
INSERT #dr (Lc, Tier, Sev, Dom, Rep, Findings, Assets, ScoreSum, ScoreMax)
SELECT Lc, Tier, Sev, Dom, Rep, SUM(Findings), COUNT(DISTINCT AssetKey), SUM(ScoreSum), MAX(ScoreMax) FROM #dp WHERE 1 = 1{PRED} GROUP BY Lc, Tier, Sev, Dom, Rep;
INSERT #da (G, Tier, Sev, Dom, Rep, Lc, Assets)
SELECT GROUPING_ID(Tier, Sev, Dom, Rep), Tier, Sev, Dom, Rep, Lc, COUNT(DISTINCT AssetKey) FROM #dp WHERE 1 = 1{PRED} GROUP BY Lc, CUBE (Tier, Sev, Dom, Rep);
'@
        }
        [int](& $Run @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @d date = '$Day';
DECLARE @c int = $(if ($null -eq $cid) { 'NULL' } else { [int]$cid });
BEGIN TRAN;
DELETE FROM sidata.$table WHERE [Day] = @d;
INSERT sidata.$table ([Day], CollectionId, Tier, Severity, SecurityDomain, ReportName, Findings, Assets, ScoreTotal, ScoreMax, CiLifecycle)
SELECT @d, @c, Tier, Sev, Dom, Rep, SUM(Findings), SUM(Assets), ISNULL(SUM(ScoreSum), 0), MAX(ScoreMax), Lc
FROM #dr GROUP BY Lc, Tier, Sev, Dom, Rep;
DECLARE @n int = @@ROWCOUNT;
IF OBJECT_ID('sidata.$assets') IS NOT NULL
BEGIN
    DELETE FROM sidata.$assets WHERE [Day] = @d;
    INSERT sidata.$assets ([Day], CollectionId, GroupingId, Tier, Severity, SecurityDomain, ReportName, Assets, CiLifecycle)
    SELECT @d, @c, G, Tier, Sev, Dom, Rep, SUM(Assets), Lc FROM #da GROUP BY G, Tier, Sev, Dom, Rep, Lc;
END;
COMMIT;
DROP TABLE #dp; DROP TABLE #dr; DROP TABLE #da;
SELECT @n;
"@ 'scalar')
    }
    [int](& $Invoke $null $null 'session' $onSession)
}

function Invoke-SIDataServices {
    <#
        One collection's services (Get-SIDataServicesSql; -Counted: its counted twin) -- on a real database's seam in ranges:
        the membership sources and everything after the per-asset counts run as the one statement's own text (they are per
        asset and per service, not per finding); the per-asset counts (#a) are made a FindingId range at a time and folded a
        range of assets at a time. Any other seam: the one statement. Answers the service rows written.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId, [switch]$Counted, [object[]]$Sources = (Get-SIDataServiceSources),
          [scriptblock]$Log, [long]$FirstSize = 50000, [long]$TargetMs = 5000)
    $sql = Get-SIDataServicesSql -Sources $Sources -Counted:$Counted
    if (-not (Test-SIDataSessionRangedSeam $Invoke)) { return [int](& $Invoke $sql @{ CollectionId = $CollectionId } 'scalar') }
    if ($Invoke.PSObject.Properties['SIRangeFirstTake'] -and [long]$Invoke.SIRangeFirstTake -gt 0) { $FirstSize = [long]$Invoke.SIRangeFirstTake }
    # a batch of a session takes no parameter: the collection's id (a number) is written in
    $text = $sql.Replace('@CollectionId', [string][int]$CollectionId)
    $iA = $text.IndexOf('CREATE TABLE #a ('); $iIns = $text.IndexOf("INSERT #a`r`nSELECT"); if ($iIns -lt 0) { $iIns = $text.IndexOf("INSERT #a`nSELECT") }
    $iMem = $text.IndexOf('CREATE TABLE #mem')
    if ($iA -lt 0 -or $iIns -lt $iA -or $iMem -lt $iIns) { throw 'the services statement is not in the shape its ranges are cut from' }
    $head = $text.Substring(0, $iA); $createA = $text.Substring($iA, $iIns - $iA); $insA = $text.Substring($iIns, $iMem - $iIns); $tail = $text.Substring($iMem)
    $gb = $insA.LastIndexOf('GROUP BY f.AssetKey;')
    if ($gb -lt 0) { throw 'the services statement is not in the shape its ranges are cut from' }
    # the per-asset counts of one FindingId range, into #ap (the same expressions)
    $insAp = ($insA.Substring(0, $gb).Replace('INSERT #a', 'INSERT #ap').TrimEnd() + ' AND f.FindingId > {AFTER} AND f.FindingId <= {UPTO}' + "`r`n" + 'GROUP BY f.AssetKey;')
    $what = $(if ($Counted) { 'v3 model    : the services without exempted findings' } else { 'v3 model    : the services' })
    $cid = $CollectionId
    $onSession = {
        param($Run)
        & $Run $head 'none'
        & $Run ($createA + "SELECT TOP (0) * INTO #ap FROM #a;`r`nCREATE CLUSTERED INDEX CX_ap ON #ap (AssetKey);") 'none'
        $null = Invoke-SIDataSessionIdRanges -Run $Run -CollectionId $cid -What $what -Log $Log -FirstSize $FirstSize -TargetMs $TargetMs -Text $insAp
        $null = Invoke-SIDataSessionKeyRanges -Run $Run -Table '#ap' -Column 'AssetKey' -What $what -Log $Log -TargetMs $TargetMs -Text @'
INSERT #a
SELECT AssetKey, MAX(AssetName), MIN(Tier), SUM(Findings), SUM(Critical), SUM(High), SUM(Medium), SUM(Low), SUM(T0), SUM(T1), SUM(T2), SUM(T3), SUM(TU),
       SUM(WeightedTotal), SUM(RiskTotal), MAX(MaxWeighted)
FROM #ap WHERE 1 = 1{PRED} GROUP BY AssetKey;
'@
        [int](& $Run ("SET XACT_ABORT ON;`r`n" + $tail) 'scalar')
    }
    [int](& $Invoke $null $null 'session' $onSession)
}

# ------------------------------------------------------------------------------------------------------------------
#  EXEMPTED FINDINGS (#264): the counted twins of every pre-computed aggregate
# ------------------------------------------------------------------------------------------------------------------
#  An exemption never removes a finding: Risk Analysis marks it and the load copies the mark (sidata.Finding.ExemptionId).
#  Each aggregate the pages read exists twice -- the table over EVERY finding and its "...Counted" twin over the findings
#  without a mark -- so a page answers "exempted counted" and "not counted" from a pre-computed table, never from a live
#  GROUP BY over finding rows. CHOICE (measured, see docs\DESIGN.md "Exempted findings"): aggregate both variants at sync
#  time rather than subtract at read time -- the distinct counts (assets per group, CIs per service) and the highest scores
#  cannot be subtracted, and the twin costs one more pass over ONE collection per load.

function Get-SIDataExemptedSchemaCheckSql {
    <# 1 when the database carries the mark columns and every counted twin (si-data-schema.sql, #264), else 0. #>
    "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'ExemptionId') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'ExemptedDerivedAt') IS NOT NULL AND OBJECT_ID('sidata.FindingDailyCounted') IS NOT NULL AND OBJECT_ID('sidata.FindingFacetCounted') IS NOT NULL AND OBJECT_ID('sidata.DepartmentFacetCounted') IS NOT NULL AND OBJECT_ID('sidata.ServiceRiskCounted') IS NOT NULL AND OBJECT_ID('sidata.ServiceAssetCounted') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataUnexemptedSql {
    <#
        Complete collections whose counted twins are not computed yet (new loads, and once every earlier one) or are STALE: a
        base aggregate (DerivedAt, ServicesDerivedAt, ResolvedAt) was recomputed after them. Newest first. The base steps
        never touch the twins: the timestamps they already stamp are what makes a twin stale.
    #>
    "SELECT CollectionId, CollectionTime, CASE WHEN DerivedAt IS NULL THEN 0 ELSE 1 END AS Derived, CASE WHEN ResolvedVersion IS NULL THEN 0 ELSE 1 END AS Resolved, CASE WHEN ServicesDerivedAt IS NULL THEN 0 ELSE 1 END AS ServicesDerived FROM sidata.Collection WHERE Status = 'Complete' AND Kind = 'Detailed' AND (ExemptedDerivedAt IS NULL OR ExemptedDerivedAt < DerivedAt OR ExemptedDerivedAt < ServicesDerivedAt OR ExemptedDerivedAt < ResolvedAt)$(Get-SIDataLiveFilter)$(Get-SIDataBuildFilter) ORDER BY CollectionTime DESC"
}

function Get-SIDataExemptedStampSql {
    "UPDATE sidata.Collection SET ExemptedDerivedAt = SYSUTCDATETIME() WHERE CollectionId = @CollectionId; SELECT @@ROWCOUNT;"
}

function Invoke-SIDataExemptedVariants {
    <#
        ONE collection's counted twins: the day's FindingDailyCounted (the day's latest collection, as the base table), its
        FindingFacetCounted (when its views' data is derived), DepartmentFacetCounted (when its departments are resolved,
        -Departments) and ServiceRiskCounted / ServiceAssetCounted (when its services are derived, -Services) -- then
        ExemptedDerivedAt. A twin whose base is not computed yet (no departments resolved, no services derived) is skipped:
        its base is empty for the collection too, and computing the base later stamps a time newer than ExemptedDerivedAt,
        so the twin follows on the next sync. A collection whose views' data is not derived yet stays pending.
        Returns @{ CollectionId; Daily; Facets; Departments; Services; Stamped; Deferred }. 3.1.83: Deferred = why the counted
        facets waited beside a paused index build -- then nothing is stamped (the next pass builds the twins again).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)]$Collection, [switch]$Services, [switch]$Departments, [scriptblock]$Log)
    $cid = [int]$Collection.CollectionId
    $t = ConvertTo-SIDataUtc $Collection.CollectionTime
    $out = [ordered]@{ CollectionId = $cid; Daily = $null; Facets = $null; Departments = $null; Services = $null; Stamped = $false; Deferred = '' }
    $out.Daily = [int](Invoke-SIDataFindingDaily -Invoke $Invoke -Counted -Day $t.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) -Log $Log)
    if ([int]$Collection.Derived -ne 1) { return [pscustomobject]$out }
    $fsz = [long]0
    # #1273 a collection the one-parse derive wrote (TypedAt): the counted facets read typed columns only, never DetailJson;
    # any other: as before
    $typedFacets = Test-SIDataCollectionTyped -Invoke $Invoke -CollectionId $cid
    $fdef = ''
    $out.Facets = Invoke-SIDataFacet -Invoke $Invoke -CollectionId $cid -Counted -Typed:$typedFacets -BatchSize ([ref]$fsz) -Log $Log -Deferred ([ref]$fdef)
    if ($Departments -and [int]$Collection.Resolved -eq 1) { $out.Departments = [int](Invoke-SIDataDepartmentFacet -Invoke $Invoke -CollectionId $cid -Counted -Log $Log) }
    if ($Services -and [int]$Collection.ServicesDerived -eq 1) { $out.Services = [int](Invoke-SIDataServices -Invoke $Invoke -CollectionId $cid -Counted -Log $Log) }
    # 3.1.83 (confirmation review): the counted facets DEFERRED beside a paused index build -- ExemptedDerivedAt is NOT stamped, so
    # the collection stays pending (Get-SIDataUnexemptedSql) and the next pass builds its twins again; an empty result stamps as before
    if ($fdef) { $out.Deferred = $fdef; return [pscustomobject]$out }
    $out.Stamped = ([int](& $Invoke (Get-SIDataExemptedStampSql) @{ CollectionId = $cid } 'scalar')) -eq 1
    [pscustomobject]$out
}

# ------------------------------------------------------------------------------------------------------------------
#  #1480 GROUP A -- A NEW MERGE INTO AN OLDER BUILT COLLECTION REBUILDS ONLY WHAT MOVED (owner 2026-11-28 "Rebuild only
#  what moved"; the seam: engine\pro-data\_shared\SI-DataScopedRederive.ps1, docs\SCOPED-REDERIVE-SEAM.md). The steps of
#  this file -- the derive (typed columns, facets, services), the risk score's parts, the Summary rows' parts, the counted
#  twins (with the counted day totals) -- and the day totals of a merge day, for ONE collection @CollectionId whose moved
#  findings are in sidata.MergeScope (FromKey = the key the finding had when the collection was built; ToKey = its key now).
#  WHAT A MERGE CHANGES: only sidata.Finding.AssetKey (SI-DataAssetMerge.ps1; a collection in which it also gives a finding
#  its tier has no rows in sidata.MergeScope for it and is derived again in full). Every typed column and every risk part
#  depends on DetailJson and Cve only, so a group's findings, sums and highest values are the same before and after; what
#  changes is a DISTINCT ASSET count and whatever is keyed by the asset (the services). THE AFFECTED SET: the findings of the
#  collection whose key is one of the affected assets (every FromKey and ToKey) -- it holds every moved finding (on its
#  ToKey) and every finding an affected asset had when the collection was built (its key then = COALESCE(FromKey, AssetKey)).
#  A group's asset count changes by (distinct keys now - distinct keys then) over that set: whole numbers, exact.
#  The float sums are kept as built: equal to today's full step up to the order of the additions, which today's own ranged
#  steps do not fix either (their ranges are sized from measured time). Every step does nothing when the collection's own
#  mark is not set (the run's full step then builds it, as today), never moves a mark, and writes only rows that change.
#  The department facet is built in full for the collection (FindingFacet, FindingFacetCounted: it follows the departments,
#  which the department step may change for any finding -- SI-DataResponsibility.ps1).
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataScopedAffectedSql {
    <# PURE. #aff = the affected assets of collection @CollectionId: every FromKey and ToKey of its scope rows. #>
    @'
CREATE TABLE #aff (AssetKey nvarchar(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #aff (AssetKey) SELECT FromKey FROM sidata.MergeScope WHERE CollectionId = @CollectionId UNION SELECT ToKey FROM sidata.MergeScope WHERE CollectionId = @CollectionId;
'@
}

function Get-SIDataScopedMovedFilter {
    <# PURE. The typed / parts statements' row filter: the moved findings of @CollectionId. #>
    'f.CollectionId = @CollectionId AND f.FindingId IN (SELECT ms.FindingId FROM sidata.MergeScope AS ms WHERE ms.CollectionId = @CollectionId)'
}

function Read-SIDataScopedMarks {
    <# The collection's marks (each $true when set; a column the database does not have = $false), its CollectionTime and
       its ResolvedVersion's text. Throws when the collection is not there. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId)
    $names = @('DerivedAt', 'ServicesDerivedAt', 'ResolvedVersion', 'ResolvedAt', 'ExemptedDerivedAt', 'RiskPartsAt', 'TypedAt')
    $have = @(@(& $Invoke "SELECT name AS N FROM sys.columns WHERE object_id = OBJECT_ID(N'sidata.Collection')" @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { [string]$_['N'] })
    $sel = @(foreach ($n in $names) { if ($have -contains $n) { "CASE WHEN [$n] IS NULL THEN 0 ELSE 1 END AS [$n]" } else { "0 AS [$n]" } })
    $rv = if ($have -contains 'ResolvedVersion') { 'CONVERT(nvarchar(128), ResolvedVersion) AS RV' } else { 'CAST(NULL AS nvarchar(128)) AS RV' }
    $row = @(@(& $Invoke ("SELECT CollectionTime, " + ($sel -join ', ') + ", $rv FROM sidata.Collection WHERE CollectionId = @CollectionId") @{ CollectionId = $CollectionId } 'reader') | ForEach-Object { $_ } | Where-Object { $_ })[0]
    if (-not $row) { throw ('collection {0} is not in the database' -f $CollectionId) }
    $h = [ordered]@{ CollectionTime = $row['CollectionTime']; ResolvedVersionText = ([string]$row['RV']).Trim() }
    foreach ($n in $names) { $h[$n] = ([int]$row[$n] -eq 1) }
    [pscustomobject]$h
}

function Get-SIDataScopedStepDoneSql {
    <#
        PURE. #1538 THE "STEP DONE" MARK of a scoped count update ('Assets = Assets + delta' is not safe to run twice, and the
        SQL helpers run a statement again after a connection lost after its COMMIT -- Azure SQL 4083). Three pieces for the
        statement of @CollectionId whose step is the SQL expression -StepExpr (nvarchar(64)):
          .Declare -- before the transaction: the scope the update is for (the newest MarkedAt and the number of the
                      collection's sidata.MergeScope rows) and @sdDone = 0;
          .Check   -- FIRST INSIDE the transaction: @sdDone = 1 when the mark of that step names the same scope (locked);
          .Write   -- INSIDE the same transaction, after the update: the mark written for that scope.
        The update runs only when @sdDone = 0. A new merge in the collection changes the scope (a later MarkedAt or more
        rows), so its update is applied; the marks go with the collection's scope rows (SI-DataScopedRederive.ps1). A
        database without the mark table (its schema not applied yet) runs the update as before.
    #>
    param([Parameter(Mandatory)][string]$StepExpr)
    [pscustomobject]@{
        Declare = @"
DECLARE @sdStep nvarchar(64) = $StepExpr, @sdAt datetime2(3), @sdRows bigint, @sdDone bit = 0, @sdMark bit = 0;
SELECT @sdAt = MAX(MarkedAt), @sdRows = COUNT_BIG(*) FROM sidata.MergeScope WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.MergeScopeStepDone') IS NOT NULL SET @sdMark = 1;
"@
        Check = @"
IF @sdMark = 1
    SELECT @sdDone = 1 FROM sidata.MergeScopeStepDone AS sd WITH (UPDLOCK, HOLDLOCK)
    WHERE sd.CollectionId = @CollectionId AND sd.Step = @sdStep AND EXISTS (SELECT sd.ScopeMarkedAt, sd.ScopeRows INTERSECT SELECT @sdAt, @sdRows);
"@
        Write = @"
IF @sdMark = 1 AND @sdDone = 0
BEGIN
    DELETE FROM sidata.MergeScopeStepDone WHERE CollectionId = @CollectionId AND Step = @sdStep;
    INSERT sidata.MergeScopeStepDone (CollectionId, Step, ScopeMarkedAt, ScopeRows, DoneAt) VALUES (@CollectionId, @sdStep, @sdAt, @sdRows, SYSUTCDATETIME());
END;
"@
    }
}

function Get-SIDataFacetScopedDeltaSql {
    <#
        PURE. The facet aggregate (-Counted: its counted twin) of @CollectionId after a merge: every (facet, value) whose
        distinct asset count changed gets Assets + (keys now - keys then) over the affected set; findings, sums and highest
        values stay (the same findings carry each value). The department facet is not touched here (built in full,
        Get-SIDataFacetDepartmentSql). The facts are the full step's own text (Get-SIDataFacetFactsSql) with the same
        switches. #1538: the update and its step-done mark ('facet' / 'facet-counted') in one transaction -- the same
        statement run again for the same scope changes nothing (Get-SIDataScopedStepDoneSql). Answers the rows written
        (0 when the mark says it was done).
    #>
    param([switch]$Counted, [switch]$FixColumn, [switch]$Typed)
    $table = 'FindingFacet'; $where = 'CollectionId = @CollectionId AND AssetKey IN (SELECT a.AssetKey FROM #aff AS a)'; $step = "N'facet'"
    if ($Counted) { $table = 'FindingFacetCounted'; $where += ' AND ExemptionId IS NULL'; $step = "N'facet-counted'" }
    $facts = Get-SIDataFacetFactsSql -Where $where -FixColumn:$FixColumn -Typed:$Typed
    $sd = Get-SIDataScopedStepDoneSql -StepExpr $step
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
$(Get-SIDataScopedAffectedSql)
CREATE TABLE #fd (Facet nvarchar(16) COLLATE DATABASE_DEFAULT NOT NULL, Value nvarchar(256) COLLATE DATABASE_DEFAULT NOT NULL, Delta int NOT NULL);
$facts, dd AS (
    SELECT d.Facet, d.Value, d.AssetKey AS Ak, COALESCE(ms.FromKey, d.AssetKey) AS Bk
    FROM d LEFT JOIN sidata.MergeScope AS ms ON ms.CollectionId = @CollectionId AND ms.FindingId = d.FindingId
)
INSERT #fd (Facet, Value, Delta)
SELECT Facet, Value, COUNT(DISTINCT Ak) - COUNT(DISTINCT Bk) FROM dd WHERE Facet <> N'department'
GROUP BY Facet, Value HAVING COUNT(DISTINCT Ak) <> COUNT(DISTINCT Bk);
DECLARE @n int = 0;
$($sd.Declare)
BEGIN TRAN;
$($sd.Check)
IF @sdDone = 0
BEGIN
    UPDATE t SET Assets = t.Assets + x.Delta
    FROM sidata.$table AS t JOIN #fd AS x ON x.Facet = t.Facet AND x.Value = t.Value
    WHERE t.CollectionId = @CollectionId;
    SET @n = @@ROWCOUNT;
END;
$($sd.Write)
COMMIT;
SELECT @n;
"@
}

function Get-SIDataFacetDepartmentSql {
    <#
        PURE. The department facet of @CollectionId (-Counted: of its counted twin) built in full from the findings' department
        names now -- the full step's own expressions and its staging (per value and CI, then per value); only the rows that
        differ are written. Answers 1; 0 (nothing written) for a collection whose stored rows are gone (history only: #1477's
        frozen collections, a trimmed copy) -- its department rows are never rebuilt from no rows.
    #>
    param([switch]$Counted)
    $table = 'FindingFacet'; $mark = ''
    if ($Counted) { $table = 'FindingFacetCounted'; $mark = ' AND ExemptionId IS NULL' }
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
IF NOT EXISTS (SELECT 1 FROM sidata.Finding WHERE CollectionId = @CollectionId) BEGIN SELECT 0; RETURN; END;
CREATE TABLE #dep (Value nvarchar(256) COLLATE DATABASE_DEFAULT NOT NULL, Findings int NOT NULL, Assets int NOT NULL, ScoreTotal float NOT NULL, WeightedTotal float NULL, MaxScore float NULL);
WITH f AS (
    SELECT AssetKey, RiskScore, RiskScoreWeighted, COALESCE(DepartmentName, N'(none)') AS V
    FROM sidata.Finding WHERE CollectionId = @CollectionId$mark AND (CiLifecycle IS NULL OR CiLifecycle = N'active')
), p AS (
    SELECT LEFT(V, 256) AS Value, AssetKey, COUNT(*) AS N, SUM(RiskScore) AS S, SUM(RiskScoreWeighted) AS W, MAX(RiskScore) AS M
    FROM f WHERE V <> N'' GROUP BY LEFT(V, 256), AssetKey
)
INSERT #dep (Value, Findings, Assets, ScoreTotal, WeightedTotal, MaxScore)
SELECT Value, SUM(N), COUNT(DISTINCT AssetKey), ISNULL(SUM(S), 0), SUM(W), MAX(M) FROM p GROUP BY Value;
BEGIN TRAN;
DELETE t FROM sidata.$table AS t
WHERE t.CollectionId = @CollectionId AND t.Facet = N'department'
  AND NOT EXISTS (SELECT 1 FROM #dep AS d WHERE CONVERT(varbinary(512), d.Value) = CONVERT(varbinary(512), t.Value)
                  AND EXISTS (SELECT d.Findings, d.Assets, d.ScoreTotal, d.WeightedTotal, d.MaxScore INTERSECT SELECT t.Findings, t.Assets, t.ScoreTotal, t.WeightedTotal, t.MaxScore));
INSERT sidata.$table (CollectionId, Facet, Value, Findings, Assets, ScoreTotal, WeightedTotal, MaxScore)
SELECT @CollectionId, N'department', d.Value, d.Findings, d.Assets, d.ScoreTotal, d.WeightedTotal, d.MaxScore FROM #dep AS d
WHERE NOT EXISTS (SELECT 1 FROM sidata.$table AS t WHERE t.CollectionId = @CollectionId AND t.Facet = N'department' AND t.Value = d.Value);
COMMIT;
SELECT 1;
"@
}

function Get-SIDataServicesScopedSql {
    <#
        PURE. The services of @CollectionId after a merge (-Counted: the counted twins, membership from sidata.ServiceMember):
        the affected CIs' membership (every source, in order, only their rows), their per-CI rows (ServiceMember,
        ServiceAsset) made again exactly as the full statement makes them (Get-SIDataServicesSql), and every service one of
        them was in or is in now made again from its CI rows -- its tier counts (not on the CI rows) changed by the affected
        CIs' counts now minus then. Answers 1.
    #>
    param([object[]]$Sources = (Get-SIDataServiceSources), [switch]$Counted)
    $risk = 'ServiceRisk'; $asset = 'ServiceAsset'; $mark = ''
    if ($Counted) { $risk = 'ServiceRiskCounted'; $asset = 'ServiceAssetCounted'; $mark = ' AND f.ExemptionId IS NULL' }
    $ins = New-Object System.Collections.Generic.List[string]
    if ($Counted) {
        $ins.Add("INSERT #m (AssetKey, ServiceKey, ServiceName, Source, Prio)`r`nSELECT sm.AssetKey, sm.ServiceKey, sm.ServiceName, sm.Source, 1 FROM sidata.ServiceMember AS sm WHERE sm.CollectionId = @CollectionId AND sm.AssetKey IN (SELECT a.AssetKey FROM #aff AS a);")
    } else {
        $i = 0
        foreach ($s in @($Sources)) {
            Test-SIDataServiceSource -Source $s
            $i++
            $ins.Add(("INSERT #m (AssetKey, ServiceKey, ServiceName, Source, Prio)`r`nSELECT LEFT(src.AssetKey, 400), LEFT(LTRIM(RTRIM(src.ServiceKey)), 256), LEFT(src.ServiceName, 400), N'{0}', {1}`r`nFROM (`r`n{2}`r`n) AS src`r`nWHERE src.AssetKey IS NOT NULL AND NULLIF(LTRIM(RTRIM(src.ServiceKey)), N'') IS NOT NULL AND src.AssetKey IN (SELECT a.AssetKey FROM #aff AS a);" -f $s.Name, $i, ([string]$s.Sql).Trim()))
        }
    }
    $member = ''
    if (-not $Counted) {
        $member = "DELETE FROM sidata.ServiceMember WHERE CollectionId = @CollectionId AND AssetKey IN (SELECT a.AssetKey FROM #aff AS a);`r`nINSERT sidata.ServiceMember (CollectionId, ServiceKey, AssetKey, ServiceName, Source)`r`nSELECT @CollectionId, ServiceKey, AssetKey, ServiceName, Source FROM #mem;"
    }
    $k = "LOWER(REPLACE(REPLACE(REPLACE(f.Severity, N' ', N''), N'-', N''), N'_', N''))"
    $sev = @{
        C = "CASE WHEN $k IN (N'critical', N'veryhigh') THEN 1 ELSE 0 END"
        H = "CASE WHEN $k = N'high' THEN 1 ELSE 0 END"
        M = "CASE WHEN $k IN (N'mediumhigh', N'medium', N'moderate') THEN 1 ELSE 0 END"
        L = "CASE WHEN $k = N'low' THEN 1 ELSE 0 END"
    }
    $tiers = "SUM(CASE WHEN f.Tier = 0 THEN 1 ELSE 0 END), SUM(CASE WHEN f.Tier = 1 THEN 1 ELSE 0 END), SUM(CASE WHEN f.Tier = 2 THEN 1 ELSE 0 END),`r`n       SUM(CASE WHEN f.Tier = 3 THEN 1 ELSE 0 END), SUM(CASE WHEN f.Tier IS NULL OR f.Tier > 3 THEN 1 ELSE 0 END)"
    (@'
SET NOCOUNT ON;
SET XACT_ABORT ON;
{AFF}
CREATE TABLE #m (AssetKey nvarchar(400) COLLATE DATABASE_DEFAULT NOT NULL, ServiceKey nvarchar(256) COLLATE DATABASE_DEFAULT NOT NULL, ServiceName nvarchar(400) COLLATE DATABASE_DEFAULT NULL, Source nvarchar(32) COLLATE DATABASE_DEFAULT NOT NULL, Prio int NOT NULL);
{SOURCES}
CREATE TABLE #a (AssetKey nvarchar(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, AssetName nvarchar(400) COLLATE DATABASE_DEFAULT NULL, Tier tinyint NULL, Findings int NOT NULL,
                 Critical int NOT NULL, High int NOT NULL, Medium int NOT NULL, Low int NOT NULL,
                 T0 int NOT NULL, T1 int NOT NULL, T2 int NOT NULL, T3 int NOT NULL, TU int NOT NULL,
                 WeightedTotal float NULL, RiskTotal float NULL, MaxWeighted float NULL);
INSERT #a
SELECT f.AssetKey, MAX(f.AssetName), MIN(f.Tier), COUNT(*),
       SUM({C}), SUM({H}), SUM({M}), SUM({L}),
       {TIERS},
       SUM(f.RiskScoreWeighted), SUM(f.RiskScore), MAX(f.RiskScoreWeighted)
FROM sidata.Finding AS f
WHERE f.CollectionId = @CollectionId AND f.AssetKey IS NOT NULL AND f.AssetKey IN (SELECT a.AssetKey FROM #aff AS a){MARK}
GROUP BY f.AssetKey /* one-statement-ok: only the merged From / To assets' findings (#aff) */;
-- the affected CIs' tier counts when the collection was built (their findings then: the moved ones on their FromKey)
CREATE TABLE #tb (AssetKey nvarchar(400) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, T0 int NOT NULL, T1 int NOT NULL, T2 int NOT NULL, T3 int NOT NULL, TU int NOT NULL);
INSERT #tb
SELECT COALESCE(ms.FromKey, f.AssetKey),
       {TIERS}
FROM sidata.Finding AS f LEFT JOIN sidata.MergeScope AS ms ON ms.CollectionId = f.CollectionId AND ms.FindingId = f.FindingId
WHERE f.CollectionId = @CollectionId AND f.AssetKey IN (SELECT a.AssetKey FROM #aff AS a){MARK}
GROUP BY COALESCE(ms.FromKey, f.AssetKey) /* one-statement-ok: only the merged From / To assets' findings (#aff) */;
CREATE TABLE #mem (ServiceKey nvarchar(256) COLLATE DATABASE_DEFAULT NOT NULL, AssetKey nvarchar(400) COLLATE DATABASE_DEFAULT NOT NULL, ServiceName nvarchar(400) COLLATE DATABASE_DEFAULT NULL, Source nvarchar(32) COLLATE DATABASE_DEFAULT NOT NULL);
INSERT #mem (ServiceKey, AssetKey, ServiceName, Source)
SELECT x.ServiceKey, x.AssetKey, x.ServiceName, x.Source
FROM (SELECT m.ServiceKey, m.AssetKey, m.ServiceName, m.Source,
             ROW_NUMBER() OVER (PARTITION BY m.ServiceKey, m.AssetKey ORDER BY m.Prio, m.ServiceName) AS Rn
      FROM #m AS m) AS x
JOIN #a AS a ON a.AssetKey = x.AssetKey
WHERE x.Rn = 1;
CREATE TABLE #sa (ServiceKey nvarchar(256) COLLATE DATABASE_DEFAULT NOT NULL, AssetKey nvarchar(400) COLLATE DATABASE_DEFAULT NOT NULL, ServiceName nvarchar(400) COLLATE DATABASE_DEFAULT NULL, Source nvarchar(32) COLLATE DATABASE_DEFAULT NULL,
                  ServiceCount int NOT NULL);
WITH cnt AS (SELECT AssetKey, COUNT(*) AS N FROM #mem GROUP BY AssetKey)
INSERT #sa (ServiceKey, AssetKey, ServiceName, Source, ServiceCount)
SELECT m.ServiceKey, m.AssetKey, m.ServiceName, m.Source, cnt.N
FROM #mem AS m JOIN cnt ON cnt.AssetKey = m.AssetKey;
INSERT #sa (ServiceKey, AssetKey, ServiceName, Source, ServiceCount)
SELECT N'', a.AssetKey, NULL, NULL, 0
FROM #a AS a LEFT JOIN #mem AS m ON m.AssetKey = a.AssetKey
WHERE m.AssetKey IS NULL;
-- every service an affected CI was in (its rows as built) or is in now
CREATE TABLE #ts (ServiceKey nvarchar(256) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #ts (ServiceKey)
SELECT x.ServiceKey FROM sidata.{ASSET} AS x WHERE x.CollectionId = @CollectionId AND x.AssetKey IN (SELECT a.AssetKey FROM #aff AS a)
UNION SELECT s.ServiceKey FROM #sa AS s;
-- their tier counts: changed by the affected CIs' counts now minus then
CREATE TABLE #tt (ServiceKey nvarchar(256) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, D0 int NOT NULL, D1 int NOT NULL, D2 int NOT NULL, D3 int NOT NULL, DU int NOT NULL);
INSERT #tt (ServiceKey, D0, D1, D2, D3, DU)
SELECT ts.ServiceKey, ISNULL(n.T0, 0) - ISNULL(o.T0, 0), ISNULL(n.T1, 0) - ISNULL(o.T1, 0), ISNULL(n.T2, 0) - ISNULL(o.T2, 0), ISNULL(n.T3, 0) - ISNULL(o.T3, 0), ISNULL(n.TU, 0) - ISNULL(o.TU, 0)
FROM #ts AS ts
LEFT JOIN (SELECT s.ServiceKey, SUM(a.T0) AS T0, SUM(a.T1) AS T1, SUM(a.T2) AS T2, SUM(a.T3) AS T3, SUM(a.TU) AS TU
           FROM #sa AS s JOIN #a AS a ON a.AssetKey = s.AssetKey GROUP BY s.ServiceKey) AS n ON n.ServiceKey = ts.ServiceKey
LEFT JOIN (SELECT x.ServiceKey, SUM(b.T0) AS T0, SUM(b.T1) AS T1, SUM(b.T2) AS T2, SUM(b.T3) AS T3, SUM(b.TU) AS TU
           FROM sidata.{ASSET} AS x JOIN #tb AS b ON b.AssetKey = x.AssetKey WHERE x.CollectionId = @CollectionId GROUP BY x.ServiceKey) AS o ON o.ServiceKey = ts.ServiceKey;
-- the CI rows of those services after the change: the others as stored, the affected ones made again
CREATE TABLE #nsa (ServiceKey nvarchar(256) COLLATE DATABASE_DEFAULT NOT NULL, AssetKey nvarchar(400) COLLATE DATABASE_DEFAULT NOT NULL, ServiceName nvarchar(400) COLLATE DATABASE_DEFAULT NULL,
                   Source nvarchar(32) COLLATE DATABASE_DEFAULT NULL, AssetName nvarchar(400) COLLATE DATABASE_DEFAULT NULL, ServiceCount int NOT NULL, Findings int NOT NULL,
                   Critical int NOT NULL, High int NOT NULL, Medium int NOT NULL, Low int NOT NULL, WeightedTotal float NULL, RiskTotal float NULL, MaxWeighted float NULL);
INSERT #nsa
SELECT x.ServiceKey, x.AssetKey, x.ServiceName, x.Source, x.AssetName, x.ServiceCount, x.Findings, x.Critical, x.High, x.Medium, x.Low, x.WeightedTotal, x.RiskTotal, x.MaxWeighted
FROM sidata.{ASSET} AS x JOIN #ts AS ts ON ts.ServiceKey = x.ServiceKey
WHERE x.CollectionId = @CollectionId AND NOT EXISTS (SELECT 1 FROM #aff AS a WHERE a.AssetKey = x.AssetKey);
INSERT #nsa
SELECT s.ServiceKey, s.AssetKey, s.ServiceName, s.Source, a.AssetName, s.ServiceCount, a.Findings, a.Critical, a.High, a.Medium, a.Low, a.WeightedTotal, a.RiskTotal, a.MaxWeighted
FROM #sa AS s JOIN #a AS a ON a.AssetKey = s.AssetKey;
-- the full statement's per-service rows, over those CI rows
WITH nm AS (
    SELECT ServiceKey, ServiceName, ROW_NUMBER() OVER (PARTITION BY ServiceKey ORDER BY COUNT(*) DESC, ServiceName) AS Rn
    FROM #nsa WHERE ServiceName IS NOT NULL GROUP BY ServiceKey, ServiceName
), top1 AS (
    SELECT s.ServiceKey, s.AssetKey, s.AssetName, s.WeightedTotal,
           ROW_NUMBER() OVER (PARTITION BY s.ServiceKey ORDER BY CASE WHEN s.WeightedTotal IS NULL THEN 1 ELSE 0 END, s.WeightedTotal DESC, s.AssetKey) AS Rn
    FROM #nsa AS s
), src AS (
    SELECT d.ServiceKey, STRING_AGG(CONVERT(nvarchar(200), d.Source), N', ') WITHIN GROUP (ORDER BY d.Source) AS Sources
    FROM (SELECT DISTINCT ServiceKey, Source FROM #nsa WHERE Source IS NOT NULL) AS d
    GROUP BY d.ServiceKey
), agg AS (
    SELECT s.ServiceKey, COUNT(*) AS Assets, SUM(CASE WHEN s.ServiceCount > 1 THEN 1 ELSE 0 END) AS SharedAssets, SUM(s.Findings) AS Findings,
           SUM(s.WeightedTotal) AS WeightedTotal, SUM(s.WeightedTotal) / COUNT(*) AS WeightedPerAsset, SUM(s.RiskTotal) AS RiskTotal, MAX(s.MaxWeighted) AS MaxWeighted,
           SUM(s.Critical) AS Critical, SUM(s.High) AS High, SUM(s.Medium) AS Medium, SUM(s.Low) AS Low
    FROM #nsa AS s
    GROUP BY s.ServiceKey
)
SELECT agg.ServiceKey, nm.ServiceName, agg.Assets, agg.SharedAssets, agg.Findings, agg.WeightedTotal, agg.WeightedPerAsset, agg.RiskTotal, agg.MaxWeighted,
       agg.Critical, agg.High, agg.Medium, agg.Low,
       ISNULL(r.Tier0, 0) + tt.D0 AS Tier0, ISNULL(r.Tier1, 0) + tt.D1 AS Tier1, ISNULL(r.Tier2, 0) + tt.D2 AS Tier2, ISNULL(r.Tier3, 0) + tt.D3 AS Tier3,
       ISNULL(r.TierUnclassified, 0) + tt.DU AS TierUnclassified,
       top1.AssetKey AS TopAssetKey, top1.AssetName AS TopAssetName, top1.WeightedTotal AS TopAssetWeighted, src.Sources
INTO #sr
FROM agg
JOIN #tt AS tt ON tt.ServiceKey = agg.ServiceKey
LEFT JOIN sidata.{RISK} AS r ON r.CollectionId = @CollectionId AND r.ServiceKey = agg.ServiceKey
LEFT JOIN nm ON nm.ServiceKey = agg.ServiceKey AND nm.Rn = 1
LEFT JOIN top1 ON top1.ServiceKey = agg.ServiceKey AND top1.Rn = 1
LEFT JOIN src ON src.ServiceKey = agg.ServiceKey;
BEGIN TRAN;
DELETE FROM sidata.{ASSET} WHERE CollectionId = @CollectionId AND AssetKey IN (SELECT a.AssetKey FROM #aff AS a);
{MEMBER}
INSERT sidata.{ASSET} (CollectionId, ServiceKey, AssetKey, ServiceName, Source, AssetName, Tier, ServiceCount, Findings, Critical, High, Medium, Low, WeightedTotal, RiskTotal, MaxWeighted)
SELECT @CollectionId, s.ServiceKey, s.AssetKey, s.ServiceName, s.Source, a.AssetName, a.Tier, s.ServiceCount, a.Findings, a.Critical, a.High, a.Medium, a.Low, a.WeightedTotal, a.RiskTotal, a.MaxWeighted
FROM #sa AS s JOIN #a AS a ON a.AssetKey = s.AssetKey;
DELETE FROM sidata.{RISK} WHERE CollectionId = @CollectionId AND ServiceKey IN (SELECT ts.ServiceKey FROM #ts AS ts);
INSERT sidata.{RISK} (CollectionId, ServiceKey, ServiceName, Assets, SharedAssets, Findings, WeightedTotal, WeightedPerAsset, RiskTotal, MaxWeighted,
                           Critical, High, Medium, Low, Tier0, Tier1, Tier2, Tier3, TierUnclassified, TopAssetKey, TopAssetName, TopAssetWeighted, Sources)
SELECT @CollectionId, ServiceKey, ServiceName, Assets, SharedAssets, Findings, WeightedTotal, WeightedPerAsset, RiskTotal, MaxWeighted,
       Critical, High, Medium, Low, Tier0, Tier1, Tier2, Tier3, TierUnclassified, TopAssetKey, TopAssetName, TopAssetWeighted, Sources
FROM #sr;
COMMIT;
SELECT 1;
'@).Replace('{AFF}', (Get-SIDataScopedAffectedSql).TrimEnd()).Replace('{RISK}', $risk).Replace('{ASSET}', $asset).Replace('{MEMBER}', $member).Replace('{MARK}', $mark).Replace('{SOURCES}', ($ins -join "`r`n")).Replace('{TIERS}', $tiers).Replace('{C}', $sev.C).Replace('{H}', $sev.H).Replace('{M}', $sev.M).Replace('{L}', $sev.L)
}

function Get-SIDataFindingDailyScopedSql {
    <#
        PURE. The day's totals (-Counted: the counted twins) of @Day ('yyyy-MM-dd') whose collection is @CollectionId, after a
        merge in it: every group (FindingDaily) and every cell of the CUBE (AssetDaily) whose distinct asset count changed gets
        Assets + (keys now - keys then) over the affected set; findings, sums and highest scores stay. #1538: both updates and
        their step-done mark ('daily:<day>' / 'daily-counted:<day>') in one transaction -- the same statement run again for
        the same scope changes nothing (Get-SIDataScopedStepDoneSql). Answers the FindingDaily rows written (0 when the mark
        says it was done).
    #>
    param([switch]$Counted)
    $table = 'FindingDaily'; $assets = 'AssetDaily'; $mark = ''; $step = "N'daily:' + CONVERT(nvarchar(10), @d, 23)"
    if ($Counted) { $table = 'FindingDailyCounted'; $assets = 'AssetDailyCounted'; $mark = ' AND f.ExemptionId IS NULL'; $step = "N'daily-counted:' + CONVERT(nvarchar(10), @d, 23)" }
    $sd = Get-SIDataScopedStepDoneSql -StepExpr $step
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @d date = CONVERT(date, @Day, 23);
$(Get-SIDataScopedAffectedSql)
SELECT f.CiLifecycle AS Lc, f.Tier, ISNULL(f.Severity, '') AS Sev, ISNULL(f.SecurityDomain, '') AS Dom, ISNULL(f.ReportName, '') AS Rep,
       f.AssetKey AS Ak, COALESCE(ms.FromKey, f.AssetKey) AS Bk
INTO #x
FROM sidata.Finding AS f LEFT JOIN sidata.MergeScope AS ms ON ms.CollectionId = f.CollectionId AND ms.FindingId = f.FindingId
WHERE f.CollectionId = @CollectionId AND f.AssetKey IN (SELECT a.AssetKey FROM #aff AS a)$mark;
SELECT Lc, Tier, Sev, Dom, Rep, COUNT(DISTINCT Ak) - COUNT(DISTINCT Bk) AS Delta INTO #gd
FROM #x GROUP BY Lc, Tier, Sev, Dom, Rep HAVING COUNT(DISTINCT Ak) <> COUNT(DISTINCT Bk);
SELECT GROUPING_ID(Tier, Sev, Dom, Rep) AS G, Tier, Sev, Dom, Rep, Lc, COUNT(DISTINCT Ak) - COUNT(DISTINCT Bk) AS Delta INTO #cd
FROM #x GROUP BY Lc, CUBE (Tier, Sev, Dom, Rep) HAVING COUNT(DISTINCT Ak) <> COUNT(DISTINCT Bk);
DECLARE @n int = 0;
$($sd.Declare)
BEGIN TRAN;
$($sd.Check)
IF @sdDone = 0
BEGIN
    UPDATE t SET Assets = t.Assets + g.Delta
    FROM sidata.$table AS t JOIN #gd AS g ON EXISTS (SELECT t.Tier, t.Severity, t.SecurityDomain, t.ReportName, t.CiLifecycle INTERSECT SELECT g.Tier, g.Sev, g.Dom, g.Rep, g.Lc)
    WHERE t.[Day] = @d AND t.CollectionId = @CollectionId;
    SET @n = @@ROWCOUNT;
    IF OBJECT_ID('sidata.$assets') IS NOT NULL
        UPDATE t SET Assets = t.Assets + g.Delta
        FROM sidata.$assets AS t JOIN #cd AS g ON t.GroupingId = g.G AND EXISTS (SELECT t.Tier, t.Severity, t.SecurityDomain, t.ReportName, t.CiLifecycle INTERSECT SELECT g.Tier, g.Sev, g.Dom, g.Rep, g.Lc)
        WHERE t.[Day] = @d AND t.CollectionId = @CollectionId;
END;
$($sd.Write)
COMMIT;
SELECT @n;
"@
}

function Get-SIDataFindingDailyScopedStateSql {
    <# PURE. For @Day: the day's collection as the full day total picks it (the latest complete Detailed one), whether the
       retention removed its rows, its scope rows, whether every one of them was marked at or after @Since ('' = no
       condition), whether it is built, and its stored day rows. #>
    param([switch]$Counted)
    $table = if ($Counted) { 'FindingDailyCounted' } else { 'FindingDaily' }
    @"
SET NOCOUNT ON;
DECLARE @d date = CONVERT(date, @Day, 23);
DECLARE @c int = (SELECT TOP (1) CollectionId FROM sidata.Collection
                  WHERE Kind = 'Detailed' AND Status = 'Complete' AND CollectionTime >= @d AND CollectionTime < DATEADD(day, 1, @d)
                  ORDER BY CollectionTime DESC);
DECLARE @gone int = 0;
IF @c IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL
    EXEC sp_executesql N'SELECT @g = COUNT(*) FROM sidata.Collection WHERE CollectionId = @c AND RetiredAt IS NOT NULL', N'@c int, @g int OUTPUT', @c = @c, @g = @gone OUTPUT;
DECLARE @scope bigint = 0, @fresh int = 0;
IF OBJECT_ID('sidata.MergeScope') IS NOT NULL AND @c IS NOT NULL
    EXEC sp_executesql N'SELECT @n = COUNT_BIG(*), @f = CASE WHEN NULLIF(@s, N'''') IS NULL OR MIN(MarkedAt) >= DATEADD(millisecond, -2, CONVERT(datetime2(7), @s, 126)) THEN 1 ELSE 0 END FROM sidata.MergeScope WHERE CollectionId = @c',
        N'@c int, @s nvarchar(40), @n bigint OUTPUT, @f int OUTPUT', @c = @c, @s = @Since, @n = @scope OUTPUT, @f = @fresh OUTPUT;
SELECT @c AS C, @gone AS Gone, @scope AS Scope, @fresh AS Fresh,
       (SELECT CASE WHEN DerivedAt IS NULL THEN 0 ELSE 1 END FROM sidata.Collection WHERE CollectionId = @c) AS Built,
       (SELECT COUNT_BIG(*) FROM sidata.$table WHERE [Day] = @d AND CollectionId = @c) AS DayRows;
"@
}

function Invoke-SIDataFindingDailyScoped {
    <#
        #1480 step 6: the day's totals of -Day (-Counted: the counted twins) after a merge, only what moved
        (Get-SIDataFindingDailyScopedSql) -- when the day's collection is built, has scope rows, every one of them marked at or
        after -Since (the database's clock before this run's merges; '' = no condition), and has stored day rows. Answers
        $true when done so; $false = the caller makes the day's totals in full, as today. Never throws ($false).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Day, [switch]$Counted, [string]$Since = '', [int]$CollectionId = 0, [scriptblock]$Log)
    try {
        if ($Day -notmatch '^\d{4}-\d{2}-\d{2}$') { return $false }
        $st = @(@(& $Invoke (Get-SIDataFindingDailyScopedStateSql -Counted:$Counted) @{ Day = $Day; Since = $Since } 'reader') | ForEach-Object { $_ } | Where-Object { $_ })[0]
        if (-not $st -or $null -eq $st['C'] -or $st['C'] -is [System.DBNull]) { return $false }
        $c = [int]$st['C']
        if ($CollectionId -gt 0 -and $c -ne $CollectionId) { return $false }
        if ([int]$st['Gone'] -gt 0 -or [long]$st['Scope'] -le 0 -or [int]$st['Fresh'] -ne 1 -or [int]$st['Built'] -ne 1 -or [long]$st['DayRows'] -le 0) { return $false }
        $null = & $Invoke (Get-SIDataFindingDailyScopedSql -Counted:$Counted) @{ CollectionId = $c; Day = $Day } 'scalar'
        if ($Log) { & $Log 'INFO' ("v3 model    : the day's totals{0} ({1}): only the merged findings' assets counted again" -f $(if ($Counted) { ' without exempted findings' } else { '' }), $Day) }
        $true
    } catch {
        if ($Log) { & $Log 'INFO' ("v3 model    : the day's totals ({0}) are made in full ({1})" -f $Day, $_.Exception.Message) }
        $false
    }
}

function Invoke-SIDataDeriveCollectionScoped {
    <#
        #1480 step 1 (Invoke-SIDataDeriveCollection) for the scope -Scope (Get-SIDataScopedScope): the moved findings' typed
        columns written again with the derive's own statement and switches; the facets' asset counts changed by what moved and
        the department facet built in full; the affected CIs' services (Get-SIDataServicesScopedSql). Nothing when the
        collection is not derived (DerivedAt): the run's derive builds it. Throws when the database lacks the one-parse derive's
        columns (the collection then takes today's full path).
    #>
    param([Parameter(Mandatory)]$Scope)
    $i = $Scope.Invoke; $c = [int]$Scope.CollectionId; $p = @{ CollectionId = $c }
    $one = { param([string]$s) ([string](& $i $s @{} 'scalar')) -eq '1' }
    if (-not (& $one (Get-SIDataViewsSchemaCheckSql))) { return }
    $mk = Read-SIDataScopedMarks -Invoke $i -CollectionId $c
    if (-not $mk.DerivedAt) { return }
    if (-not (& $one (Get-SIDataTypedReadySql))) { throw 'the database does not carry the one-parse derive''s columns' }
    $svc = & $one (Get-SIDataServicesSchemaCheckSql)
    $fix = & $one (Get-SIDataFixSchemaCheckSql)
    $cat = & $one "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'RaCategory') IS NOT NULL THEN 1 ELSE 0 END"
    $rowCols = & $one "SELECT CASE WHEN COL_LENGTH('sidata.Finding', 'RaFillRiskFactorConsequence') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RaRowsAt') IS NOT NULL THEN 1 ELSE 0 END"
    $rowsDone = $false
    if ($rowCols) { $rowsDone = ([string](& $i "SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.Collection WHERE CollectionId = @CollectionId AND RaRowsAt IS NOT NULL) THEN 1 ELSE 0 END" $p 'scalar') -eq '1') }
    $parts = Test-SIDataRiskPartsReady -Invoke $i
    $skip = ''
    if ((Get-SIDataParseAtInsertMode) -eq 'on' -and (& $one (Get-SIDataParseAtInsertReadySql))) {
        $skip = Get-SIDataTypedFingerprint -Services:$svc -Fix:$fix -Category:$cat -RowColumns:$rowCols -RiskParts:$parts
    }
    # (1) the moved findings' typed columns: their values follow their row only, so the same as the collection holds
    [void](& $i (Get-SIDataDeriveTypedSql -Services:$svc -Fix:$fix -Category:$cat -RiskParts:$parts -RowColumns:($rowCols -and -not $rowsDone) -SkipPrint $skip -RowFilter (Get-SIDataScopedMovedFilter)) $p 'scalar')
    # (2) the facets: the asset counts of what moved; the department facet in full -- by the department step (#1495: it builds
    # that facet from the departments it resolves), here only when the database has no department step
    $typedFacets = $fix -and $mk.TypedAt
    [void](& $i (Get-SIDataFacetScopedDeltaSql -FixColumn:$fix -Typed:$typedFacets) $p 'scalar')
    $deptStep = $false; if (Get-Command -Name Get-SIDataResponsibilitySchemaCheckSql -ErrorAction SilentlyContinue) { $deptStep = & $one (Get-SIDataResponsibilitySchemaCheckSql) }
    if (-not $deptStep) { [void](& $i (Get-SIDataFacetDepartmentSql) $p 'scalar') }
    # (3) the services of the affected CIs (only when the collection's services were derived; else the run's derive does them)
    if ($svc -and $mk.ServicesDerivedAt) {
        if (Get-Command -Name Use-SIDataCmdbServiceSource -ErrorAction SilentlyContinue) { $null = Use-SIDataCmdbServiceSource -Invoke $i }
        [void](& $i (Get-SIDataServicesScopedSql -Sources (Get-SIDataServiceSources)) $p 'scalar')
    }
}

function Invoke-SIDataRiskPartsScoped {
    <# #1480 step 2 (Invoke-SIDataRiskPartsBackfill): the moved findings' risk score parts written again (they follow the row
       only). Nothing when the database has no parts or the collection is not stamped (RiskPartsAt). #>
    param([Parameter(Mandatory)]$Scope)
    $i = $Scope.Invoke; $c = [int]$Scope.CollectionId
    if (-not (Test-SIDataRiskPartsReady -Invoke $i)) { return }
    if (-not (Read-SIDataScopedMarks -Invoke $i -CollectionId $c).RiskPartsAt) { return }
    [void](& $i (Get-SIDataRiskPartsSql -RowFilter (Get-SIDataScopedMovedFilter)) @{ CollectionId = $c } 'scalar')
}

function Invoke-SIDataExemptedVariantsScoped {
    <#
        #1480 step 5 (Invoke-SIDataExemptedVariants) for -Scope: the counted twins changed by what moved, the same way as their
        base tables -- the counted day totals (the day's collection is this one; else the day made in full, as today), the
        counted facets (asset counts; the department facet in full), the counted departments (the departments the department
        step touched, SI-DataResponsibility.ps1 Get-SIDataScopedTouchedDepartments) and the counted services. Nothing when the
        twins are pending for the collection (the run's step builds them). An exemption mark is never changed (today's
        re-derive copies it from Risk Analysis' rows and checks nothing again). ExemptedDerivedAt is not moved.
    #>
    param([Parameter(Mandatory)]$Scope)
    $i = $Scope.Invoke; $c = [int]$Scope.CollectionId; $p = @{ CollectionId = $c }
    $one = { param([string]$s) ([string](& $i $s @{} 'scalar')) -eq '1' }
    if (-not (& $one (Get-SIDataViewsSchemaCheckSql)) -or -not (& $one (Get-SIDataExemptedSchemaCheckSql))) { return }
    $pend = @(@(& $i (Get-SIDataUnexemptedSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ } | ForEach-Object { [int]$_['CollectionId'] })
    if ($pend -contains $c) { return }
    $mk = Read-SIDataScopedMarks -Invoke $i -CollectionId $c
    if (-not $mk.ExemptedDerivedAt) { return }
    $svc = & $one (Get-SIDataServicesSchemaCheckSql)
    $dept = $false; if (Get-Command -Name Get-SIDataResponsibilitySchemaCheckSql -ErrorAction SilentlyContinue) { $dept = & $one (Get-SIDataResponsibilitySchemaCheckSql) }
    $day = (ConvertTo-SIDataUtc $mk.CollectionTime).ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    if (-not (Invoke-SIDataFindingDailyScoped -Invoke $i -Day $day -Counted -CollectionId $c)) { $null = Invoke-SIDataFindingDaily -Invoke $i -Counted -Day $day }
    if (-not $mk.DerivedAt) { return }
    $typedFacets = Test-SIDataCollectionTyped -Invoke $i -CollectionId $c
    [void](& $i (Get-SIDataFacetScopedDeltaSql -Counted -Typed:$typedFacets) $p 'scalar')
    [void](& $i (Get-SIDataFacetDepartmentSql -Counted) $p 'scalar')
    if ($dept -and $mk.ResolvedVersion) {
        if (-not (Get-Command -Name Get-SIDataScopedTouchedDepartments -ErrorAction SilentlyContinue)) { throw 'the departments the department step touched are not known' }
        $t = Get-SIDataScopedTouchedDepartments -CollectionId $c
        if ($null -eq $t) { throw 'the departments the department step touched are not known' }
        if (-not (Get-Command -Name Get-SIDataDepartmentFacetScopedSql -ErrorAction SilentlyContinue)) { throw 'the department step''s file is not loaded' }
        [void](& $i (Get-SIDataDepartmentFacetScopedSql -Counted) @{ CollectionId = $c; Depts = $t } 'scalar')
    }
    if ($svc -and $mk.ServicesDerivedAt) { [void](& $i (Get-SIDataServicesScopedSql -Counted) $p 'scalar') }
}

function Register-SIDataScopedStepsDataSql {
    <# #1480 group A: this file's scoped steps (the seam: SI-DataScopedRederive.ps1 Invoke-SIDataScopedStepRegistrations). #>
    if (-not (Get-Command -Name Register-SIDataScopedStep -ErrorAction SilentlyContinue)) { return }
    Register-SIDataScopedStep -Name 'Invoke-SIDataDeriveCollection' -Block { param($Scope) Invoke-SIDataDeriveCollectionScoped -Scope $Scope }
    Register-SIDataScopedStep -Name 'Invoke-SIDataRiskPartsBackfill' -Block { param($Scope) Invoke-SIDataRiskPartsScoped -Scope $Scope }
    # the Summary rows' parts follow the Summary row only (RowJson, its own columns), never a CI: nothing of them moves
    Register-SIDataScopedStep -Name 'Invoke-SIDataSummaryRiskParts' -Block { param($Scope) }
    Register-SIDataScopedStep -Name 'Invoke-SIDataExemptedVariants' -Block { param($Scope) Invoke-SIDataExemptedVariantsScoped -Scope $Scope }
    # step 6 marks the run's views ready (sidata.ViewState): nothing of one collection a merge changes -- today's full step for
    # a collection is empty (Get-SIDataScopedFullStepSql), and the run's own step runs after the pass as today
    Register-SIDataScopedStep -Name 'Set-SIDataViewsReady' -Block { param($Scope) }
}
Register-SIDataScopedStepsDataSql

function Get-SIDataNewestWholeText {
    <# PURE. The SQL that fills @whole with the newest WHOLE collection of each kind: complete, not marked as removed, and not one
       whose own verdict says a source was not read to the end. Where a kind has none that is whole, its newest complete one.
       A removal by age never takes these: when collecting stands still, the last good result stays, however old it is. #>
    @'
DECLARE @whole TABLE (CollectionId int NOT NULL, Kind nvarchar(16) NOT NULL, CollectionTime datetime2(3) NOT NULL);
DECLARE @wq nvarchar(max) = N'SELECT x.CollectionId, x.Kind, x.CollectionTime FROM (SELECT c.CollectionId, c.Kind, c.CollectionTime, ROW_NUMBER() OVER (PARTITION BY c.Kind ORDER BY '
  + CASE WHEN OBJECT_ID('sidata.CollectionTrust') IS NOT NULL THEN N'CASE WHEN EXISTS (SELECT 1 FROM sidata.CollectionTrust AS t WHERE t.CollectionTime = c.CollectionTime AND t.Grain = c.Kind AND t.Trusted = 0) THEN 1 ELSE 0 END, ' ELSE N'' END
  + N'c.CollectionTime DESC) AS N FROM sidata.Collection AS c WHERE c.Status = N''Complete'''
  + CASE WHEN COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL THEN N' AND c.RetiredAt IS NULL' ELSE N'' END + N') AS x WHERE x.N = 1';
INSERT @whole (CollectionId, Kind, CollectionTime) EXEC sp_executesql @wq;
'@
}
function Get-SIDataNewestWholeSql {
    <# The newest whole collection of each kind: CollectionId, Kind, CollectionTime, and when that kind was last collected, whole or not (NewestTime). SELECT only. #>
    "SET NOCOUNT ON;`n" + (Get-SIDataNewestWholeText) + "`nSELECT w.CollectionId, w.Kind, w.CollectionTime, (SELECT MAX(c.CollectionTime) FROM sidata.Collection AS c WHERE c.Kind = w.Kind) AS NewestTime FROM @whole AS w;"
}
function Get-SIDataPausedKindLine {
    <# PURE. The line of the clean-up about a kind of collection that is no longer collected (Invoke-SIDataRetention PausedKinds). #>
    param([Parameter(Mandatory)]$Kind)
    [string]::Format([Globalization.CultureInfo]::InvariantCulture, 'no {0} collection has been made since {1:yyyy-MM-dd}, longer ago than the retention time. Its last good one ({2:yyyy-MM-dd}) stays; assets that were last seen before the retention time and that nothing still stored names are removed as usual', $Kind.Kind, $Kind.NewestTime, $Kind.CollectionTime)
}
function Get-SIDataPurgeTargetsSql {
    <# Collections past retention, and loads that died outside the look-back window (they would never be retried). Never the
       newest whole one of its kind (Get-SIDataNewestWholeText), never the published one. #>
    "SET NOCOUNT ON;`n" + (Get-SIDataNewestWholeText) + "`n" + @'
-- ONE TRUSTED RUN: the collection the web app shows (sidata.PublishedRun) is never purged, however old it is
DECLARE @pub int = NULL;
IF OBJECT_ID('sidata.PublishedRun') IS NOT NULL
    EXEC sp_executesql N'SELECT @p = DetailedCollectionId FROM sidata.PublishedRun WHERE Name = N''current''', N'@p int OUTPUT', @p = @pub OUTPUT;
SELECT CollectionId, CollectionTime, Status FROM sidata.Collection
WHERE (CollectionTime < CONVERT(datetime2(3), @Cutoff, 126)
   OR (Status = 'Loading' AND CollectionTime < CONVERT(datetime2(3), @StaleLoading, 126)
       -- 3.1.83 scoped review: a load that WAITS beside a paused index build (its deferral mark) is never removed as a stale load
       AND NOT EXISTS (SELECT 1 FROM sidata.ViewState AS v WHERE v.Name = N'datasync:deferred:' + CAST(sidata.Collection.CollectionId AS nvarchar(12)))))
  AND CollectionId <> ISNULL(@pub, -1)
  AND NOT EXISTS (SELECT 1 FROM @whole AS w WHERE w.CollectionId = sidata.Collection.CollectionId)
ORDER BY CollectionTime ASC
'@
}

# ------------------------------------------------------------------------------------------------------------------
#  3.1.83 (scoped review) A LOAD THAT WAITS beside a paused index build (a removal it needs stopped there): its collection
#  carries a DEFERRAL MARK in sidata.ViewState ('datasync:deferred:<CollectionId>' = when it first waited, UTC) from the run
#  that deferred it until it is loaded (the mark is cleared) or removed (by hand, or past retention -- the collection's removal
#  takes the mark with it). While it is marked it is never removed as a stale load (Get-SIDataPurgeTargetsSql) nor as an
#  abandoned / stopped run (Get-SIDataCollectionRetentionPlan); once older than the look-back it is named in a WARN line.
# ------------------------------------------------------------------------------------------------------------------
function Get-SIDataDeferredMarkName {
    <# PURE. The deferral mark of -CollectionId (at most 64 characters). #>
    param([Parameter(Mandatory)][int]$CollectionId)
    'datasync:deferred:{0}' -f $CollectionId
}

function Get-SIDataDeferredMarkSetSql {
    <# PURE. The mark written once (the time it FIRST waited is kept): @Name. Answers 1. #>
    "SET NOCOUNT ON; IF OBJECT_ID('sidata.ViewState') IS NULL BEGIN SELECT 0; RETURN; END; IF NOT EXISTS (SELECT 1 FROM sidata.ViewState WHERE Name = @Name) INSERT sidata.ViewState (Name, Value) VALUES (@Name, CONVERT(nvarchar(64), SYSUTCDATETIME(), 126)); SELECT 1;"
}

function Get-SIDataDeferredMarkClearSql {
    <# PURE. The mark removed (the load went through): @Name. Answers the rows removed. #>
    "SET NOCOUNT ON; IF OBJECT_ID('sidata.ViewState') IS NULL BEGIN SELECT 0; RETURN; END; DELETE FROM sidata.ViewState WHERE Name = @Name; SELECT @@ROWCOUNT;"
}

function Get-SIDataDeferredStaleSql {
    <# PURE. The marked collections still not complete that are older than the stale-load bound: CollectionId, CollectionTime,
       Since (when they first waited) -- @OlderThan: the stale-load bound (ISO). SELECT only. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.ViewState') IS NULL BEGIN SELECT CAST(NULL AS int) AS CollectionId, CAST(NULL AS datetime2(3)) AS CollectionTime, CAST(NULL AS nvarchar(64)) AS Since WHERE 1 = 0; RETURN; END;
SELECT c.CollectionId, c.CollectionTime, v.Value AS Since
FROM sidata.Collection AS c
JOIN sidata.ViewState AS v ON v.Name = N'datasync:deferred:' + CAST(c.CollectionId AS nvarchar(12))
WHERE c.Status <> N'Complete' AND c.CollectionTime < CONVERT(datetime2(3), @OlderThan, 126)
ORDER BY c.CollectionTime ASC;
'@
}

function Set-SIDataDeferredMark {
    <# The deferral mark of each -CollectionIds set (-Clear: removed). Never throws; $false when one could not be written. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [int[]]$CollectionIds = @(), [switch]$Clear)
    $ok = $true
    foreach ($id in @($CollectionIds | Where-Object { $_ -gt 0 } | Select-Object -Unique)) {
        try { $null = & $Invoke $(if ($Clear) { Get-SIDataDeferredMarkClearSql } else { Get-SIDataDeferredMarkSetSql }) @{ Name = (Get-SIDataDeferredMarkName -CollectionId $id) } 'scalar' } catch { $ok = $false }
    }
    $ok
}

function Get-SIDataPurgeBatchSql {
    <# One batch of one collection's child rows. -Table: Finding | Recommendation. The table name is from an allow-list, never input. #>
    param([Parameter(Mandatory)][ValidateSet('Finding', 'Recommendation')][string]$Table)
    "DELETE TOP (@Batch) FROM sidata.$Table WHERE CollectionId = @CollectionId; SELECT @@ROWCOUNT;"
}

function Get-SIDataPurgeCollectionSql {
    @'
SET XACT_ABORT ON;
BEGIN TRAN;
DELETE FROM sidata.FindingDaily WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.FindingDailyCounted') IS NOT NULL DELETE FROM sidata.FindingDailyCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.AssetDaily') IS NOT NULL DELETE FROM sidata.AssetDaily WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.AssetDailyCounted') IS NOT NULL DELETE FROM sidata.AssetDailyCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.FindingFacetCounted') IS NOT NULL DELETE FROM sidata.FindingFacetCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.DepartmentFacetCounted') IS NOT NULL DELETE FROM sidata.DepartmentFacetCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.ServiceRiskCounted') IS NOT NULL DELETE FROM sidata.ServiceRiskCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.ServiceAssetCounted') IS NOT NULL DELETE FROM sidata.ServiceAssetCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.FindingFacet') IS NOT NULL DELETE FROM sidata.FindingFacet WHERE CollectionId = @CollectionId;
-- 3.1.83 scoped review: the facet stage's rows and a load's deferral mark never stay behind a removed collection
IF OBJECT_ID('sidata.FindingFacetStage') IS NOT NULL DELETE FROM sidata.FindingFacetStage WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.ViewState') IS NOT NULL DELETE FROM sidata.ViewState WHERE Name = N'datasync:deferred:' + CAST(@CollectionId AS nvarchar(12));
IF OBJECT_ID('sidata.DepartmentFacet') IS NOT NULL DELETE FROM sidata.DepartmentFacet WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.ServiceRisk') IS NOT NULL DELETE FROM sidata.ServiceRisk WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.ServiceAsset') IS NOT NULL DELETE FROM sidata.ServiceAsset WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.ServiceMember') IS NOT NULL DELETE FROM sidata.ServiceMember WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.AssetCorrelation') IS NOT NULL DELETE FROM sidata.AssetCorrelation WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.CollectionPartial') IS NOT NULL DELETE FROM sidata.CollectionPartial WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.IssueContext') IS NOT NULL DELETE FROM sidata.IssueContext WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.CveSummary') IS NOT NULL DELETE FROM sidata.CveSummary WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.CveSummaryCounted') IS NOT NULL DELETE FROM sidata.CveSummaryCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.CveSummaryState') IS NOT NULL DELETE FROM sidata.CveSummaryState WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.AssetRiskSummary') IS NOT NULL DELETE FROM sidata.AssetRiskSummary WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.AssetRiskSummaryCounted') IS NOT NULL DELETE FROM sidata.AssetRiskSummaryCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.AssetRiskSummaryState') IS NOT NULL DELETE FROM sidata.AssetRiskSummaryState WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.DomainCategory') IS NOT NULL DELETE FROM sidata.DomainCategory WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.DomainCategoryState') IS NOT NULL DELETE FROM sidata.DomainCategoryState WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.ReportPreviewCount') IS NOT NULL DELETE FROM sidata.ReportPreviewCount WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.ReportPreviewState') IS NOT NULL DELETE FROM sidata.ReportPreviewState WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.CiFindingSummary') IS NOT NULL DELETE FROM sidata.CiFindingSummary WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.CiFindingSummaryState') IS NOT NULL DELETE FROM sidata.CiFindingSummaryState WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.FindingChange') IS NOT NULL DELETE FROM sidata.FindingChange WHERE CollectionId = @CollectionId OR PrevCollectionId = @CollectionId;
IF OBJECT_ID('sidata.FindingChangeCounted') IS NOT NULL DELETE FROM sidata.FindingChangeCounted WHERE CollectionId = @CollectionId OR PrevCollectionId = @CollectionId;
IF OBJECT_ID('sidata.AssetChange') IS NOT NULL DELETE FROM sidata.AssetChange WHERE CollectionId = @CollectionId OR PrevCollectionId = @CollectionId;
IF OBJECT_ID('sidata.AssetChangeCounted') IS NOT NULL DELETE FROM sidata.AssetChangeCounted WHERE CollectionId = @CollectionId OR PrevCollectionId = @CollectionId;
IF OBJECT_ID('sidata.ChangeCount') IS NOT NULL DELETE FROM sidata.ChangeCount WHERE CollectionId = @CollectionId OR PrevCollectionId = @CollectionId;
IF OBJECT_ID('sidata.ChangeCountCounted') IS NOT NULL DELETE FROM sidata.ChangeCountCounted WHERE CollectionId = @CollectionId OR PrevCollectionId = @CollectionId;
IF OBJECT_ID('sidata.ChangeState') IS NOT NULL DELETE FROM sidata.ChangeState WHERE CollectionId = @CollectionId OR PrevCollectionId = @CollectionId;
IF OBJECT_ID('sidata.Tier0Asset') IS NOT NULL DELETE FROM sidata.Tier0Asset WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.Tier0AssetCounted') IS NOT NULL DELETE FROM sidata.Tier0AssetCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.Tier0AssetState') IS NOT NULL DELETE FROM sidata.Tier0AssetState WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.FindingPivotCell') IS NOT NULL DELETE FROM sidata.FindingPivotCell WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.FindingPivotCellCounted') IS NOT NULL DELETE FROM sidata.FindingPivotCellCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.PivotCell') IS NOT NULL DELETE FROM sidata.PivotCell WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.FindingPivotState') IS NOT NULL DELETE FROM sidata.FindingPivotState WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.SummaryGroup') IS NOT NULL DELETE FROM sidata.SummaryGroup WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.SummaryGroupCounted') IS NOT NULL DELETE FROM sidata.SummaryGroupCounted WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.SummaryGroupState') IS NOT NULL DELETE FROM sidata.SummaryGroupState WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.SummaryGroupFindingHash') IS NOT NULL DELETE FROM sidata.SummaryGroupFindingHash WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.SummaryGroupLifecycle') IS NOT NULL DELETE FROM sidata.SummaryGroupLifecycle WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.SummaryGroupLifecycleState') IS NOT NULL DELETE FROM sidata.SummaryGroupLifecycleState WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.FindingLifecycleRisk') IS NOT NULL DELETE FROM sidata.FindingLifecycleRisk WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.RemediationAsset') IS NOT NULL DELETE FROM sidata.RemediationAsset WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.Remediation') IS NOT NULL DELETE FROM sidata.Remediation WHERE CollectionId = @CollectionId;
IF OBJECT_ID('sidata.KeyFigure') IS NOT NULL DELETE FROM sidata.KeyFigure WHERE CollectionId = @CollectionId;
DELETE FROM sidata.Collection WHERE CollectionId = @CollectionId
  AND NOT EXISTS (SELECT 1 FROM sidata.Finding WHERE CollectionId = @CollectionId)
  AND NOT EXISTS (SELECT 1 FROM sidata.Recommendation WHERE CollectionId = @CollectionId);
DECLARE @n int = @@ROWCOUNT;
-- 3.1.88: the collection's build inputs (their own table) go with it
IF @n > 0 AND OBJECT_ID('sidata.CollectionBuildInputs') IS NOT NULL DELETE FROM sidata.CollectionBuildInputs WHERE CollectionId = @CollectionId;
COMMIT;
SELECT @n;
'@
}

function Get-SIDataPurgeOrphansSql {
    <# Runs no collection refers to, and CIs not seen since the cutoff that no remaining finding or recommendation refers to (identifiers first). #>
    param([Parameter(Mandatory)][ValidateSet('Run', 'AssetIdentifier', 'AssetTag', 'Asset', 'AssetEvidence', 'AssetConflict', 'AssetIdHistory')][string]$What)
    switch ($What) {
        # #299: correlation evidence and conflicts no load has carried since the cutoff; the id history of CIs that are
        # gone (after the CI purge) -- never the history of a CI that is still in sidata.Ci (the CI build's CI->CI merge
        # events name the replacement the CMDB reconciles to; a CI is never deleted). Nothing on a database without the tables.
        'AssetEvidence' { "IF OBJECT_ID('sidata.AssetEvidence') IS NULL BEGIN SELECT 0; RETURN; END; DELETE TOP (@Batch) e FROM sidata.AssetEvidence e WHERE e.LastSeen < CONVERT(datetime2(3), @Cutoff, 126); SELECT @@ROWCOUNT;" }
        'AssetConflict' { "IF OBJECT_ID('sidata.AssetConflict') IS NULL BEGIN SELECT 0; RETURN; END; DELETE TOP (@Batch) c FROM sidata.AssetConflict c WHERE c.LastSeen < CONVERT(datetime2(3), @Cutoff, 126); SELECT @@ROWCOUNT;" }
        'AssetIdHistory' { "IF OBJECT_ID('sidata.AssetIdHistory') IS NULL BEGIN SELECT 0; RETURN; END; DELETE TOP (@Batch) h FROM sidata.AssetIdHistory h WHERE h.DetectedAt < CONVERT(datetime2(3), @Cutoff, 126) AND NOT EXISTS (SELECT 1 FROM sidata.Asset a WHERE a.AssetKey = h.AssetKey) AND NOT EXISTS (SELECT 1 FROM sidata.Ci c WHERE c.CiId = h.AssetKey); SELECT @@ROWCOUNT;" }
        # the responsibility tags of a CI that is purged (#254); nothing on a database without the table
        'AssetTag' { "IF OBJECT_ID('sidata.AssetTag') IS NULL BEGIN SELECT 0; RETURN; END; DELETE TOP (@Batch) t FROM sidata.AssetTag t JOIN sidata.Asset a ON a.AssetKey = t.AssetKey WHERE a.LastSeen < CONVERT(datetime2(3), @Cutoff, 126) AND NOT EXISTS (SELECT 1 FROM sidata.Finding f WHERE f.AssetKey = a.AssetKey) AND NOT EXISTS (SELECT 1 FROM sidata.Recommendation n WHERE n.AssetKey = a.AssetKey); SELECT @@ROWCOUNT;" }
        'Run' { "DELETE TOP (@Batch) r FROM sidata.Run r WHERE r.CollectionTime < CONVERT(datetime2(3), @Cutoff, 126) AND NOT EXISTS (SELECT 1 FROM sidata.Collection c WHERE c.RunId = r.RunId); SELECT @@ROWCOUNT;" }
        'AssetIdentifier' { "DELETE TOP (@Batch) i FROM sidata.AssetIdentifier i JOIN sidata.Asset a ON a.AssetKey = i.AssetKey WHERE a.LastSeen < CONVERT(datetime2(3), @Cutoff, 126) AND NOT EXISTS (SELECT 1 FROM sidata.Finding f WHERE f.AssetKey = a.AssetKey) AND NOT EXISTS (SELECT 1 FROM sidata.Recommendation n WHERE n.AssetKey = a.AssetKey); SELECT @@ROWCOUNT;" }
        'Asset' { "DELETE TOP (@Batch) a FROM sidata.Asset a WHERE a.LastSeen < CONVERT(datetime2(3), @Cutoff, 126) AND NOT EXISTS (SELECT 1 FROM sidata.Finding f WHERE f.AssetKey = a.AssetKey) AND NOT EXISTS (SELECT 1 FROM sidata.Recommendation n WHERE n.AssetKey = a.AssetKey) AND NOT EXISTS (SELECT 1 FROM sidata.AssetIdentifier i WHERE i.AssetKey = a.AssetKey); SELECT @@ROWCOUNT;" }
    }
}

# ------------------------------------------------------------------------------------------------------------------
#  THE WRITES
# ------------------------------------------------------------------------------------------------------------------

function Invoke-SIDataBatchedDelete {
    <#
        Runs one 'DELETE TOP (@Batch) ...; SELECT @@ROWCOUNT' until it removes nothing, sizing each batch from the last
        one's measured time (Get-SIDataNextSize). Returns the rows removed. -DeadlineUtc (#816): no new batch after it -- the
        caller's time budget (what is left is removed by its next call).
        -Housekeeping (the removal of retired collections): the housekeeping rule of the pacing -- wait until the database is
        calm, never past -DeadlineUtc (Invoke-SISqlPacingHousekeeping). -LockBound (> 0): no batch is ever larger -- the
        lock-escalation bound of the table (Get-SIDataRetireBatchBound), the rule of the key ranges; 0 = none (as before).
        -Stopped: set to $true when the housekeeping wait reached the deadline with rows possibly left.
        -ShouldStop (the clean-up as housekeeping): asked before EVERY batch; a non-empty answer (why) stops the removal there
        -- -Stopped is set and -StopWhy gets the answer; the next wake-up goes on. None given = as before.
        3.1.83 review round 2: once SQL Server's refusal beside a paused index build PINS the removal to the lock bound (see the
        catch below), it has -PinnedMinutes more (default $script:SIDataPinnedDeleteMinutes) -- no new batch after that: -Stopped
        is set and -StopWhy names the build (the rows stay; the next pass goes on). A caller that takes no stop gets an error.
        Scoped review (one budget per PASS): -PinUntil [ref] -- the pass's one deadline, shared by every delete of the pass.
        $null = none yet: the first pin of the pass sets it (now + -PinnedMinutes); set = this delete counts against it from
        its first batch (no new batch once it has passed, refused or not). Not given = the call's own deadline, as before.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, [hashtable]$Params = @{},
          [ref]$BatchSize, [long]$TargetMs = 5000, [datetime]$DeadlineUtc = [datetime]::MaxValue,
          [switch]$Housekeeping, [long]$LockBound = 0, [ref]$Stopped, [scriptblock]$ShouldStop, [ref]$StopWhy,
          [double]$PinnedMinutes = -1, [ref]$PinUntil)
    $pinMin = if ($PinnedMinutes -ge 0) { $PinnedMinutes } elseif ($script:SIDataPinnedDeleteMinutes -gt 0) { [double]$script:SIDataPinnedDeleteMinutes } else { 15.0 }
    $pinAt = $null
    if ($PinUntil -and $null -ne $PinUntil.Value) { $pinAt = [datetime]$PinUntil.Value }
    $total = 0L
    $size = [long]5000; if ($BatchSize -and $BatchSize.Value -gt 0) { $size = [long]$BatchSize.Value }
    if ($LockBound -gt 0 -and $size -gt $LockBound) { $size = $LockBound }
    # the database's own load paces the batches (SI-SqlPacing.ps1): a pause and a smaller batch only while it is saturated
    $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
    # 2026-12-01 (3.1.66) a delete of retention: paced as before, whether people use the web app or not (-AlwaysPace)
    $always = @{}; if ($paced -and (Get-Command -Name Invoke-SISqlPacing).Parameters.ContainsKey('AlwaysPace')) { $always['AlwaysPace'] = $true }
    $resumableRetried = $false; $pinBlk = $null; $justPinned = $false
    # (the pass's budget is spent: stop before a batch -- the rows stay, the next pass goes on)
    $pinStop = {
        if (-not $Stopped -and -not $StopWhy) { throw ('the removal beside a paused index build did not end within {0} min (it is pinned to the lock bound) -- the rows stay' -f $pinMin) }
        if ($Stopped) { $Stopped.Value = $true }
        if ($StopWhy) { $StopWhy.Value = (Get-SIDataPausedBuildWhy -Invoke $Invoke -ObjectId $(if ($pinBlk) { $pinBlk.ObjectId } else { 0 }) -Sql $Sql) }
    }
    while ($true) {
        # (a pin set by THIS call's refusal always gets its one batch at the bound; the check is for every batch after it)
        if ($justPinned) { $justPinned = $false } elseif ($pinAt -and [datetime]::UtcNow -ge $pinAt) { & $pinStop; break }
        if ($paced) {
            $pace = if ($Housekeeping) { Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Housekeeping -DeadlineUtc $DeadlineUtc } else { Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs @always }
            if ($pace.Shrink) { $size = [Math]::Max(100L, [long][Math]::Floor($size / 2)) }
            if ($LockBound -gt 0 -and $size -gt $LockBound) { $size = $LockBound }
            if ($Housekeeping -and $pace.PSObject.Properties['Deadline'] -and $pace.Deadline) { if ($Stopped) { $Stopped.Value = $true }; break }
        }
        # housekeeping: no new batch once the wait reached the deadline
        if ($Housekeeping -and [datetime]::UtcNow -ge $DeadlineUtc) { break }
        # housekeeping: no new batch once a run, a data sync or a data out has started (asked right before the statement)
        if ($ShouldStop) {
            $w = ''; try { $w = [string](& $ShouldStop) } catch { $w = ('whether a job started could not be read ({0})' -f $_.Exception.Message) }
            if ($w) { if ($Stopped) { $Stopped.Value = $true }; if ($StopWhy) { $StopWhy.Value = $w }; break }
        }
        $p = @{}; foreach ($k in $Params.Keys) { $p[$k] = $Params[$k] }; $p['Batch'] = $size
        $sw = [Diagnostics.Stopwatch]::StartNew()
        try { $n = [long](& $Invoke $Sql $p 'scalar') }
        catch {
            # 3.1.83: SQL Server refuses a LARGE delete on a table whose resumable index build is paused between two idle windows
            # (10637 -- a batch big enough to escalate its locks). ONCE: the same batch again at the table's lock-escalation
            # bound (and every later batch at most that). Refused again: the removal stops here (-Stopped, -StopWhy names the
            # build), the rows stay and the next pass goes on; a caller that takes no stop gets the error as before.
            $blk = Get-SIDataResumableBlock -Exception $_.Exception
            if (-not $blk) { throw }
            $bound = if ($LockBound -gt 0) { $LockBound } else { Get-SIDataDeleteLockBound -Invoke $Invoke -Sql $Sql }
            if (-not $resumableRetried -and $size -gt $bound) {
                $resumableRetried = $true; $LockBound = $bound; $size = $bound; $pinBlk = $blk; $justPinned = $true
                # (scoped review) the pass's one budget: set by its first pin, else kept as it is
                if (-not $pinAt) { $pinAt = [datetime]::UtcNow.AddMinutes($pinMin) }
                if ($PinUntil -and $null -eq $PinUntil.Value) { $PinUntil.Value = $pinAt }
                continue
            }
            if (-not $Stopped -and -not $StopWhy) { throw }
            if ($Stopped) { $Stopped.Value = $true }
            if ($StopWhy) { $StopWhy.Value = (Get-SIDataPausedBuildWhy -Invoke $Invoke -ObjectId $blk.ObjectId -Sql $Sql) }
            break
        }
        $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
        $total += $n
        if ($n -lt $size) { break }
        $size = Get-SIDataNextSize -Current $size -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 100
        if ($LockBound -gt 0 -and $size -gt $LockBound) { $size = $LockBound }
        if ([datetime]::UtcNow -ge $DeadlineUtc) { break }
        # review round 2: pinned to the lock bound beside a paused build -- bounded in time; then it stops (the rows stay)
        if ($pinAt -and [datetime]::UtcNow -ge $pinAt) { & $pinStop; break }
    }
    if ($BatchSize) { $BatchSize.Value = $size }
    $total
}

# 3.1.83 review round 2: the time a removal pinned to the lock bound beside a paused index build may take in one pass (minutes)
$script:SIDataPinnedDeleteMinutes = 15

function Get-SIDataResumableBlock {
    <#
        PURE. Is -Exception (any depth of InnerException) SQL Server's refusal beside a resumable index build (error 10637)?
        By the SqlException's number, else by its text (an invoke seam may hand the message only). $null (another error) or
        @{ ObjectId (the id the message names, 0 when none); Message }. The SAME rule as engine\pro-settings\SI-ProSchema.ps1
        Get-SIProSchemaResumableBlock (the data sync does not load that file; tests\pester\SIv3-PausedRebuildGuard holds the
        two together).
    #>
    param($Exception)
    $e = $Exception
    while ($null -ne $e) {
        $hit = $false
        $num = $null; try { if ($e.PSObject.Properties['Number']) { $num = [int]$e.Number } } catch { }
        if ($num -eq 10637) { $hit = $true }
        if (-not $hit) { try { foreach ($x in @($e.Errors)) { if ($x -and $x.PSObject.Properties['Number'] -and [int]$x.Number -eq 10637) { $hit = $true } } } catch { } }
        $msg = [string]$e.Message
        if ($hit -or $msg -match '(?i)as one or more indexes are currently in resumable index rebuild state') {
            $id = 0L; if ($msg -match '(?i)with ID (-?\d+)') { $id = [long]$Matches[1] }
            return [pscustomobject]@{ ObjectId = $id; Message = $msg }
        }
        $e = $e.InnerException
    }
    $null
}

function Get-SIDataDeleteTable {
    <# PURE. The 'schema.table' a batched DELETE statement removes from (its first FROM after DELETE), or '' when none is named. #>
    param([string]$Sql)
    $m = [regex]::Match("$Sql", '(?is)\bDELETE\b.*?\bFROM\s+\[?(\w+)\]?\.\[?(\w+)\]?')
    if ($m.Success) { '{0}.{1}' -f $m.Groups[1].Value, $m.Groups[2].Value } else { '' }
}

function Get-SIDataDeleteLockBound {
    <# The lock-escalation bound of the table -Sql deletes from: 4000 / its live indexes, at least 1 (the rule of
       Get-SIDataRetireBatchBound, for any table). Not countable / no table named = the bound of a table with one index (4000). #>
    param([scriptblock]$Invoke, [string]$Sql)
    $t = Get-SIDataDeleteTable -Sql $Sql
    $n = 0
    if ($t -and $Invoke) { try { $ix = & $Invoke (Get-SIDataIndexCountSql) @{ Table = $t } 'scalar'; if ($null -ne $ix -and -not ($ix -is [System.DBNull])) { $n = [int]$ix } } catch { $n = 0 } }
    if ($n -lt 1 -or $n -gt 1000) { $n = 1 }
    [long][Math]::Max(1, [Math]::Floor(4000 / $n))
}

function Get-SIDataPausedBuildWhy {
    <# Why a removal stopped beside a paused build: 'a paused index build of <index> on <table> (<n> %)' -- read from the
       catalog by the object id SQL named (else by the table -Sql deletes from); what cannot be read is left out. Never throws. #>
    param([scriptblock]$Invoke, [long]$ObjectId = 0, [string]$Sql = '')
    $t = Get-SIDataDeleteTable -Sql $Sql
    try {
        $q = "SET NOCOUNT ON; DECLARE @b TABLE (T nvarchar(300) NULL, I nvarchar(300) NULL, P float NULL); IF OBJECT_ID(N'sys.index_resumable_operations') IS NOT NULL INSERT @b (T, I, P) EXEC sp_executesql N'SELECT TOP (1) OBJECT_SCHEMA_NAME(r.object_id) + N''.'' + OBJECT_NAME(r.object_id), r.name, CONVERT(float, r.percent_complete) FROM sys.index_resumable_operations AS r WHERE r.object_id = CASE WHEN @O <> 0 THEN @O ELSE OBJECT_ID(@T) END ORDER BY CASE WHEN r.state_desc = N''PAUSED'' THEN 0 ELSE 1 END', N'@O bigint, @T nvarchar(300)', @O = @O, @T = @T; SELECT T, I, P FROM @b;"
        $r = @(& $Invoke $q @{ O = $ObjectId; T = $t } 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($r.Count) {
            $v = { param($n) $x = $r[0][$n]; if ($x -is [System.DBNull]) { $null } else { $x } }
            if (& $v 'I') { return [string]::Format([Globalization.CultureInfo]::InvariantCulture, 'a paused index build of {0} on {1} ({2:0.##} %)', (& $v 'I'), (& $v 'T'), [double](& $v 'P')) }
        }
    } catch { }
    if ($t) { 'a paused index build on {0}' -f $t } else { 'a paused index build' }
}

function Get-SIDataIndexCountSql {
    <# The live indexes of one table (@Table, 'schema.name'): the count the lock-escalation bound is worked out from -- the
       same count Get-SIDataRetireRangeSql makes for its own @cap. 0 when the table is not there. #>
    "SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID(@Table) AND index_id > 0 AND is_hypothetical = 0 AND is_disabled = 0;"
}

function Get-SIDataRetireBatchBound {
    <#
        The most rows ONE batched delete of a retired collection's -Table may take: below SQL Server's lock escalation (5,000
        locks of one statement), counting one lock in EVERY index of the table -- 4000 / the table's indexes, at least 1 --
        the rule of the key ranges (Get-SIDataRetireRangeSql, review S5). A lock-escalation bound, not a limit on the work:
        the removal goes on batch after batch until nothing is left. The table comes from the allow-list, never input.
        Indexes that cannot be counted: the bound of a table with one index (4000). -IndexCount: the count (tests).
    #>
    param([scriptblock]$Invoke, [Parameter(Mandatory)][ValidateSet('IssueContext', 'RaStage', 'RaDefenderKey', 'Recommendation', 'Finding', 'SummaryAsset', 'SummaryRow')][string]$Table,
          $IndexCount = $null)
    $ix = $IndexCount
    if ($null -eq $ix -and $Invoke) { try { $ix = & $Invoke (Get-SIDataIndexCountSql) @{ Table = ('sidata.' + $Table) } 'scalar' } catch { $ix = $null } }
    $n = 0; if ($null -ne $ix -and -not ($ix -is [System.DBNull])) { try { $n = [int]$ix } catch { $n = 0 } }
    # a table has at most 1,000 indexes (one clustered + 999): anything else is not a count
    if ($n -lt 1 -or $n -gt 1000) { $n = 1 }
    [long][Math]::Max(1, [Math]::Floor(4000 / $n))
}

function Get-SIDataChunkOnceSql {
    <# PURE. -Sql (one OPENJSON statement that answers its row count) as ONE transaction that also stores the chunk's own key
       (sidata.ViewState, a key 'once:...'; the next chunk removes it, the last one of a write goes after a day: no
       call of its own for that). Sent again
       after a lost answer it finds the key and answers the count: the rows are there once. Only a plain INSERT needs it (an update or a merge
       gives the same rows twice); every other statement: ''. #>
    param([Parameter(Mandatory)][string]$Sql)
    if ($Sql -notmatch '(?m)^\s*INSERT (INTO )?sidata\.' -or $Sql -match '(?i)\b(MERGE|UPDATE|DELETE|NOT EXISTS)\b') { return '' }
    # (/*once*/: the line that says what a call waits on leaves this check out and names the write, Get-SIWaitBeatWhat)
    $head = "/*once*/ IF OBJECT_ID(N'sidata.ViewState') IS NOT NULL IF EXISTS (SELECT 1 FROM sidata.ViewState WHERE Name = @SIChunk) BEGIN SELECT CONVERT(int, @SIChunkRows); RETURN; END;`n"
    $key = @'
IF OBJECT_ID(N'sidata.ViewState') IS NOT NULL
BEGIN
    IF @SIChunkDone <> N'' DELETE FROM sidata.ViewState WHERE Name = @SIChunkDone;
    ELSE DELETE TOP (1000) FROM sidata.ViewState WITH (ROWLOCK, READPAST) WHERE Name LIKE N'once:%' AND UpdatedAt < DATEADD(hour, -24, SYSUTCDATETIME());
    INSERT sidata.ViewState (Name, Value) VALUES (@SIChunk, N'1');
END;
COMMIT;
'@
    $commits = [regex]::Matches($Sql, '\bCOMMIT;').Count
    if ($commits -eq 1 -and [regex]::Matches($Sql, '\bBEGIN TRAN;').Count -eq 1) { return ($head + $Sql.Replace('COMMIT;', $key)) }
    if ($commits -eq 0 -and $Sql -notmatch '\bBEGIN TRAN\b' -and [regex]::Matches($Sql, 'SELECT @@ROWCOUNT;').Count -eq 1) {
        return ($head + "SET XACT_ABORT ON;`nBEGIN TRAN;`n" + $Sql.Replace('SELECT @@ROWCOUNT;', "DECLARE @SIn int = @@ROWCOUNT;`n" + $key + "`nSELECT @SIn;"))
    }
    ''
}

# A TEXT THAT IS LONGER THAN ITS COLUMN. The insert statements read their rows with OPENJSON ... WITH (Name nvarchar(n)): a text
# of more than n characters is CUT there after n, without an error (a finding's severity is left empty).
# The row is stored, so the load goes on; what is not stored whole is counted per column (never the value) and said, and a
# report whose KEYS are among them can't be compared with its last result.
# The keys: what the lifecycle, the connectors and the exemptions know a finding by.
$script:SIDataKeyColumns = @('AssetKey', 'RaAssetId', 'RaFindingKey', 'ConfigurationId', 'Cve', 'ReportName')
$script:SIDataTooLongRx = @{}

function Measure-SIDataTooLong {
    <#
        PURE. The texts of -Items (the JSON objects a write sends) that are longer than the column -Sql reads them into. The
        columns and their sizes are read from the statement itself (its OPENJSON ... WITH list), so there is no second list.
        Returns @{ Columns = @{ 'Severity|30' = <how many> }; KeyReports = <the reports of the rows whose key is among them> }.
    #>
    param([Parameter(Mandatory)][string]$Sql, [AllowNull()][AllowEmptyCollection()][string[]]$Items = @())
    $out = @{ Columns = @{}; KeyReports = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase) }
    if (-not $script:SIDataTooLongRx.ContainsKey($Sql)) {
        $size = @{}; $at = $Sql.IndexOf('WITH ('); $end = $(if ($at -ge 0) { $Sql.IndexOf(') j;', $at) } else { -1 })
        if ($end -gt $at) { foreach ($m in [regex]::Matches($Sql.Substring($at, $end - $at + 1), '(?<=[(,]\s*)(\w+)\s+n?varchar\((\d+)\)')) { $size[$m.Groups[1].Value] = [int]$m.Groups[2].Value } }
        $rx = $null
        if ($size.Count) {
            # a quoted name in a row's own detail is written \"name\" there, so only the row's own fields match
            $one = @(foreach ($g in ($size.Keys | Group-Object { $size[$_] })) { '(?<c>' + ((@($g.Group) | Sort-Object) -join '|') + ')":"(?>(?:[^"\\]|\\u[0-9a-fA-F]{4}|\\[^u]){' + ([int]$g.Name + 1) + '})' })
            $rx = [regex]::new('"(?:' + ($one -join '|') + ')', [System.Text.RegularExpressions.RegexOptions]::Compiled)
        }
        $script:SIDataTooLongRx[$Sql] = @{ Rx = $rx; Size = $size }
    }
    $k = $script:SIDataTooLongRx[$Sql]
    if ($null -eq $k.Rx) { return $out }
    foreach ($it in $Items) {
        if (-not $it) { continue }
        # the row's own detail (most of the text) is cut out first: '","' can't stand inside a JSON text, so it is where the detail ends
        $s = $it
        foreach ($big in '"DetailJson":"', '"RowJson":"') {
            $a = $s.IndexOf($big, [System.StringComparison]::Ordinal); if ($a -lt 0) { continue }
            $b = $s.IndexOf('","', $a + $big.Length - 1, [System.StringComparison]::Ordinal)
            $s = $s.Substring(0, $a) + $(if ($b -ge 0) { $s.Substring($b + 2) } else { '' })
        }
        for ($m = $k.Rx.Match($s); $m.Success; $m = $m.NextMatch()) {
            $c = $m.Groups['c'].Value
            $out.Columns[('{0}|{1}' -f $c, $k.Size[$c])] = 1L + [long]$out.Columns[('{0}|{1}' -f $c, $k.Size[$c])]
            if ($script:SIDataKeyColumns -contains $c) {
                $rn = [regex]::Match($it, '"ReportName":("(?:[^"\\]|\\.)*")')
                if ($rn.Success) { [void]$out.KeyReports.Add([string](ConvertFrom-Json -InputObject $rn.Groups[1].Value)) }
            }
        }
    }
    $out
}

function Format-SIDataTooLong {
    <# PURE. Measure-SIDataTooLong's columns as one plain sentence, '' when every text fitted. -KeysOnly: the keys among them. #>
    param([AllowNull()][System.Collections.IDictionary]$Columns, [switch]$KeysOnly)
    if ($null -eq $Columns) { return '' }
    $t = @(foreach ($k in @($Columns.Keys | Sort-Object)) {
        $c, $max = ([string]$k) -split '\|', 2
        if ([long]$Columns[$k] -le 0 -or ($KeysOnly -and $script:SIDataKeyColumns -notcontains $c)) { continue }
        '{0} {1} time(s) (room for {2} characters)' -f $c, [long]$Columns[$k], $max
    })
    if ($t.Count -eq 0) { return '' }
    'some values are too long for their column in the database and are not stored whole: ' + ($t -join ', ')
}

function Get-SIDataTooLongAdvice {
    <# PURE. What a person can do about a report that stays not verified because of a too long key (said once it lasts too long). #>
    param([AllowNull()][AllowEmptyString()][string]$Code = '')
    'In a report of your own, make that value shorter in its query. In a report that comes with SecurityInsight you can''t change it: SecurityInsight support has to. ' +
    ('Support hears it by itself from the heartbeat of this installation (code {0}) and opens a ticket. If this installation sends no heartbeat, send this line to support.' -f $(if ($Code) { $Code } else { 'si-ra-0920' }))
}

function Set-SIDataTooLongHold {
    <#
        The data sync's side of it (a collection loaded from Log Analytics): the reports whose keys did not fit are marked in this
        collection as not verified ('cut-unverified', the mark Risk Analysis gives a report it could not compare): the closes read
        it, so a finding that is missing from such a report is not taken as gone. A mark that can't be stored fails the load.
        HeldRuns: how many collections in a row (the one before this must carry the same mark). Returns @{ Report; HeldRuns } per report.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$CollectionTime, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Reports, [Parameter(Mandatory)][string]$Why)
    foreach ($r in $Reports) {
        if (-not "$r".Trim() -or $r.Length -gt 256) { continue }
        $n = [int](& $Invoke @'
SET XACT_ABORT ON;
DECLARE @t datetime2(3) = CONVERT(datetime2(3), @CollectionTime, 126);
BEGIN TRAN;
DECLARE @before datetime2(3) = (SELECT MAX(CollectionTime) FROM sidata.Collection WHERE Kind = N'Detailed' AND CollectionTime < @t);
DECLARE @runs int = 1 + ISNULL((SELECT ISNULL(HeldRuns, 1) FROM sidata.RaReportStatus WHERE CollectionTime = @before AND Grain = N'Detailed' AND ReportName = @ReportName AND HoldKind = N'cut-unverified'), 0);
DELETE FROM sidata.RaReportStatus WHERE CollectionTime = @t AND Grain = N'Detailed' AND ReportName = @ReportName;
INSERT sidata.RaReportStatus (CollectionTime, Grain, ReportName, State, Reason, HoldKind, HeldRuns) VALUES (@t, N'Detailed', @ReportName, N'Unverified', LEFT(@Why, 2000), N'cut-unverified', @runs);
COMMIT;
SELECT @runs;
'@ @{ CollectionTime = $CollectionTime; ReportName = $r; Why = $Why } 'scalar')
        if ($n -lt 1) { throw ("the report '{0}' could not be marked as not verified" -f $r) }
        [pscustomobject]@{ Report = $r; HeldRuns = $n }
    }
}

function Write-SIDataJsonRows {
    <#
        Sends JSON object texts in chunks through one OPENJSON statement (-Sql reads @j and returns the rows it wrote).
        Each chunk is checked: a chunk that wrote fewer rows than it carried FAILS the load -- it is never counted as
        written. The chunk size follows the measured time of the last chunk. Returns the rows written.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql,
          [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Items, [hashtable]$Params = @{},
          [ref]$ChunkChars, [long]$TargetMs = 10000, [string]$What = 'rows')
    $total = 0L
    $target = [long]2000000; if ($ChunkChars -and $ChunkChars.Value -gt 0) { $target = [long]$ChunkChars.Value }
    $i = 0
    $onceSql = Get-SIDataChunkOnceSql -Sql $Sql; $key = 'once:' + [guid]::NewGuid().ToString('n'); $chunkNo = 0
    # the database's own load paces the chunks (SI-SqlPacing.ps1): a pause and a smaller chunk only while it is saturated;
    # every item is still written, in the same order
    $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
    while ($i -lt $Items.Count) {
        if ($paced) { $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs; if ($pace.Shrink) { $target = [Math]::Max(50000L, [long][Math]::Floor($target / 2)) } }
        # one chunk at the CURRENT size, so a slow chunk shrinks the next one
        $take = New-Object System.Collections.Generic.List[string]; $len = 0L
        while ($i -lt $Items.Count -and ($take.Count -eq 0 -or ($len + $Items[$i].Length + 1) -le $target)) { $take.Add($Items[$i]); $len += $Items[$i].Length + 1; $i++ }
        $p = @{}; foreach ($k in $Params.Keys) { $p[$k] = $Params[$k] }; $p['j'] = '[' + ($take -join ',') + ']'
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $chunkNo++
        if ($onceSql) { $p['SIChunk'] = '{0}:{1}' -f $key, $chunkNo; $p['SIChunkRows'] = $take.Count; $p['SIChunkDone'] = $(if ($chunkNo -gt 1) { '{0}:{1}' -f $key, ($chunkNo - 1) } else { '' }) }
        # the batch is named; the database's own error stays inside (who asks whether it may be tried again reads it there)
        try { $n = [long](& $Invoke $(if ($onceSql) { $onceSql } else { $Sql }) $p 'scalar') }
        catch { throw (New-Object System.Exception(('{0}: batch {1} ({2} row(s)) was not written: {3}' -f $What, $chunkNo, $take.Count, $_.Exception.Message), $_.Exception)) }
        $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
        if ($n -ne $take.Count) { throw ("{0}: a chunk of {1} wrote {2} -- the load stops; nothing of this collection is shown until a full load succeeds." -f $What, $take.Count, $n) }
        $total += $n
        # the time measured is the time of THIS chunk ($len characters), so the next size is worked out from $len: a small
        # chunk that was fast (the last of a part, a small Risk Analysis bucket) says nothing about a larger one and never
        # grows the size -- it grew on every such call before, doubling to an overflow over one run (live 2026-10-13)
        $next = Get-SIDataNextSize -Current ([Math]::Max(1L, $len)) -ElapsedMs $sw.ElapsedMilliseconds -TargetMs $TargetMs -Minimum 50000
        if ($len -ge $target -or $i -lt $Items.Count) { $target = $next }   # a full chunk (the size, not the items, ended it): its time sizes the next one (at most double)
        elseif ($next -lt $len) { $target = $next }         # a part chunk that was SLOW: smaller at once
    }
    if ($ChunkChars) { $ChunkChars.Value = $target }
    $total
}

function Write-SIDataJsonRowsFrom {
    <#
        #1399 (owner 2026-11-26: "memory issues must not be a problem in any step"): Write-SIDataJsonRows over -Source, converted
        (-Convert { param($x) <json text> }) and written -ChunkRows at a time -- the JSON text of every row is never held at once.
        The same statements, the same rows, the same checks (each chunk of Write-SIDataJsonRows is its own statement already).
        Returns the rows written.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, [AllowNull()][AllowEmptyCollection()][object[]]$Source = @(),
          [Parameter(Mandatory)][scriptblock]$Convert, [hashtable]$Params = @{}, [ref]$ChunkChars, [string]$What = 'rows', [int]$ChunkRows = 5000)
    $total = 0L
    $w = @{ Invoke = $Invoke; Sql = $Sql; Params = $Params; What = $What }; if ($PSBoundParameters.ContainsKey('ChunkChars') -and $null -ne $ChunkChars) { $w['ChunkChars'] = $ChunkChars }
    $buf = New-Object System.Collections.Generic.List[string]
    foreach ($x in @($Source)) {
        if ($null -eq $x) { continue }
        $buf.Add([string](& $Convert $x))
        if ($buf.Count -ge $ChunkRows) {
            $total += Write-SIDataJsonRows @w -Items $buf.ToArray()
            $buf.Clear()
        }
    }
    if ($buf.Count -gt 0) { $total += Write-SIDataJsonRows @w -Items $buf.ToArray() }
    $total
}
function Get-SIDataPurgeDerivedTables {
    <#
        PURE. #881 The tables the purge of a collection empties for it, read from Get-SIDataPurgeCollectionSql itself (ONE
        list: a table added there is emptied in batches too): @{ Table; Prev ($true = it also holds the collection as the
        EARLIER one of a comparison, PrevCollectionId) }, in the purge's order.
    #>
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($m in [regex]::Matches((Get-SIDataPurgeCollectionSql), '(?m)DELETE FROM sidata\.(\w+) WHERE CollectionId = @CollectionId( OR PrevCollectionId = @CollectionId)?;')) {
        if ($m.Groups[1].Value -eq 'Collection') { continue }
        $out.Add([pscustomobject]@{ Table = $m.Groups[1].Value; Prev = [bool]$m.Groups[2].Success })
    }
    $out.ToArray()
}

function Get-SIDataPurgeDerivedBatchSql {
    <# #881 One batch of one derived table's rows of a collection (-Column CollectionId | PrevCollectionId); 0 on a database
       without the table. -Table comes from Get-SIDataPurgeDerivedTables (the purge's own list), never input. #>
    param([Parameter(Mandatory)][ValidatePattern('^\w+$')][string]$Table, [ValidateSet('CollectionId', 'PrevCollectionId')][string]$Column = 'CollectionId')
    "IF OBJECT_ID(N'sidata.$Table') IS NULL BEGIN SELECT 0; RETURN; END; DELETE TOP (@Batch) FROM sidata.$Table WHERE $Column = @CollectionId; SELECT @@ROWCOUNT;"
}

function Remove-SIDataCollection {
    <# Removes one collection and everything loaded under it (findings, recommendations, its daily rows), in batches.
       #881 every derived table first, in measured batches (each its own short statement -- at the largest tenant the ~50
       tables of a collection in ONE transaction filled the log), the comparisons that name it as the earlier collection too;
       then the purge's own transaction removes whatever is left (nothing, normally) and the collection row. The same rows
       go as before -- the last statement is the purge as it was. #>
    # -StopNow (3.1.68 part 2, the idle mode): asked between the tables; a stop leaves the collection part way (Stopped set) -- its
    # row stays, so it is a target of the next pass, which goes on with what is left
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$CollectionId, [ref]$BatchSize, [scriptblock]$StopNow, [double]$PinnedMinutes = -1, [ref]$PinUntil)
    $ask = { if (-not $StopNow) { return '' }; $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'stop' }; $w }
    # 3.1.83: a delete SQL Server refuses beside a paused index build (Invoke-SIDataBatchedDelete: once more at the lock bound, then
    # it stops) leaves the collection part way -- Paused says which build; its row stays, the next pass goes on with what is left
    $pz = [pscustomobject]@{ Why = '' }
    # (scoped review) the pass's one pin budget, when the caller gives it
    $pu = @{}; if ($PinUntil) { $pu['PinUntil'] = $PinUntil }
    $del = {
        param([string]$s, [hashtable]$prm)
        $st = $false; $sw = ''
        $n = Invoke-SIDataBatchedDelete -Invoke $Invoke -Sql $s -Params $prm -BatchSize $BatchSize -Stopped ([ref]$st) -StopWhy ([ref]$sw) -PinnedMinutes $PinnedMinutes @pu
        if ($st) { $pz.Why = $(if ($sw) { $sw } else { 'a paused index build' }) }
        $n
    }
    $out = { param($f, $r, $w) [pscustomobject]@{ CollectionId = $CollectionId; Findings = $f; Recommendations = $r; Stopped = $w; Paused = $pz.Why } }
    $f = & $del (Get-SIDataPurgeBatchSql -Table Finding) @{ CollectionId = $CollectionId }
    if ($pz.Why) { return (& $out $f 0L '') }
    $w = & $ask; if ($w) { return (& $out $f 0L $w) }
    $r = & $del (Get-SIDataPurgeBatchSql -Table Recommendation) @{ CollectionId = $CollectionId }
    if ($pz.Why) { return (& $out $f $r '') }
    foreach ($d in (Get-SIDataPurgeDerivedTables)) {
        $w = & $ask; if ($w) { return (& $out $f $r $w) }
        $null = & $del (Get-SIDataPurgeDerivedBatchSql -Table $d.Table) @{ CollectionId = $CollectionId }
        if (-not $pz.Why -and $d.Prev) { $null = & $del (Get-SIDataPurgeDerivedBatchSql -Table $d.Table -Column PrevCollectionId) @{ CollectionId = $CollectionId } }
        if ($pz.Why) { return (& $out $f $r '') }
    }
    $c = [int](& $Invoke (Get-SIDataPurgeCollectionSql) @{ CollectionId = $CollectionId } 'scalar')
    if ($c -ne 1) { throw ("collection {0} could not be removed (rows still refer to it)" -f $CollectionId) }
    & $out $f $r ''
}

function Invoke-SIDataRetention {
    <#
        Purges collections taken before the cutoff (and loads that died outside the look-back window), then runs no
        collection refers to and CIs not seen since the cutoff that no remaining finding refers to. sidata only.
        The newest whole collection stays, however old it is, and so does everything that was seen in it.
        A kind that is no longer collected keeps its newest whole collection and what that names, but does not hold back the rest
        (PausedKinds: Kind, CollectionTime, NewestTime).
        One that can't be removed is left out (NotRemoved: CollectionId, CollectionTime, Why) and the others are removed.
        Returns @{ Cutoff; Collections; Findings; Recommendations; Runs; Assets; Identifiers; NotRemoved; PausedKinds }.
    #>
    # -StopNow (3.1.68 part 2, the data sync's idle mode): asked before every collection and between its tables; a stop leaves the
    # rest (a collection part way stays a target: the next pass goes on) -- '' = go on
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][int]$RetentionDays, [int]$LookbackDays = 3,
          [datetime]$Now = [datetime]::UtcNow, [scriptblock]$StopNow,
          # (3.1.83 review round 2) the time a removal pinned beside a paused index build may take per delete; -1 = the default
          [double]$PinnedMinutes = -1)
    $cutoff = Get-SIDataRetentionCutoff -RetentionDays $RetentionDays -Now $Now
    $stale = $Now.ToUniversalTime().AddDays(-($LookbackDays + 1))
    # (scoped review) ONE pin budget for the whole pass: the first delete SQL Server refuses beside a paused index build sets it,
    # every later delete of this pass counts against it (Invoke-SIDataBatchedDelete -PinUntil)
    $pinRef = [ref]$null
    # (scoped review) a load that WAITS beside a paused build (its deferral mark, Get-SIDataDeferredMarkName) is never removed as a
    # stale load (Get-SIDataPurgeTargetsSql leaves it out) -- named here once it is older than the look-back, kept until it is
    # loaded or removed by hand
    $deferredKept = @()
    try { $deferredKept = @(@(& $Invoke (Get-SIDataDeferredStaleSql) @{ OlderThan = (Format-SIDataSqlTime -Time $stale) } 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $null -ne $_['CollectionId'] } |
                            ForEach-Object { [pscustomobject]@{ CollectionId = [int]$_['CollectionId']; CollectionTime = $_['CollectionTime']; Since = [string]$_['Since'] } }) } catch { $deferredKept = @() }
    $targetsRaw = (& $Invoke (Get-SIDataPurgeTargetsSql) @{ Cutoff = (Format-SIDataSqlTime -Time $cutoff); StaleLoading = (Format-SIDataSqlTime -Time $stale) } 'reader')
    $targets = @($targetsRaw)
    $batch = [long]5000
    # Paused (3.1.83): a delete SQL Server refused beside a paused index build -- the removal stopped there, the rows stay
    $sum = [ordered]@{ Cutoff = $cutoff; Collections = 0; Findings = 0L; Recommendations = 0L; Runs = 0L; Assets = 0L; Identifiers = 0L; Tags = 0L; Evidence = 0L; Stopped = ''; Paused = ''; DeferredKept = $deferredKept; NotRemoved = @(); PausedKinds = @() }
    $ask = { if (-not $StopNow) { return '' }; $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'stop' }; $w }
    foreach ($t in $targets) {
        if ($null -eq $t) { continue }
        $w = & $ask; if ($w) { $sum.Stopped = $w; return [pscustomobject]$sum }
        $r = $null
        try { $r = Remove-SIDataCollection -Invoke $Invoke -CollectionId ([int]$t['CollectionId']) -BatchSize ([ref]$batch) -StopNow $StopNow -PinnedMinutes $PinnedMinutes -PinUntil $pinRef }
        catch {
            # one that can't be removed never holds up the others; it is named, and the next pass tries it again
            $sum.NotRemoved += [pscustomobject]@{ CollectionId = [int]$t['CollectionId']; CollectionTime = $t['CollectionTime']; Why = [string]$_.Exception.Message }
            continue
        }
        if ($r.Stopped) { $sum.Stopped = $r.Stopped; $sum.Findings += $r.Findings; $sum.Recommendations += $r.Recommendations; return [pscustomobject]$sum }
        if ($r.PSObject.Properties['Paused'] -and $r.Paused) { $sum.Paused = $r.Paused; $sum.Findings += $r.Findings; $sum.Recommendations += $r.Recommendations; return [pscustomobject]$sum }
        $sum.Collections++; $sum.Findings += $r.Findings; $sum.Recommendations += $r.Recommendations
    }
    $w = & $ask; if ($w) { $sum.Stopped = $w; return [pscustomobject]$sum }
    # what was seen in the newest whole collection belongs to it: while collecting stands still its assets are not removed as "not seen"
    # (only a kind that is still collected, or all of them when nothing is: one that is switched off would hold the assets of every
    # other kind for ever. A kind that is collected but never whole is not switched off)
    $seenFrom = $cutoff
    $whole = @(@(& $Invoke (Get-SIDataNewestWholeSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $_ -is [System.Collections.IDictionary] -and $_['CollectionTime'] -is [datetime] })
    $goesOn = @($whole | Where-Object { [datetime]::SpecifyKind($_['CollectionTime'], [System.DateTimeKind]::Utc) -ge $cutoff }).Count -gt 0
    foreach ($k in $whole) {
        $kt = [datetime]::SpecifyKind($k['CollectionTime'], [System.DateTimeKind]::Utc)
        if ($goesOn -and $k['NewestTime'] -is [datetime] -and [datetime]::SpecifyKind($k['NewestTime'], [System.DateTimeKind]::Utc) -lt $cutoff) {
            $sum.PausedKinds += [pscustomobject]@{ Kind = [string]$k['Kind']; CollectionTime = $kt; NewestTime = $k['NewestTime'] }
            continue
        }
        if ($kt -lt $seenFrom) { $seenFrom = $kt }
    }
    $cp = @{ Cutoff = (Format-SIDataSqlTime -Time $seenFrom) }
    # (each its own removal; one SQL Server refuses beside a paused index build stops the rest -- Paused; the next pass goes on)
    foreach ($o in @(@('Runs', 'Run'), @('Identifiers', 'AssetIdentifier'), @('Tags', 'AssetTag'), @('Assets', 'Asset'),
                      # #299: the correlation evidence past retention, then the id history of the CIs just purged
                      @('Evidence', 'AssetEvidence'), @('Evidence', 'AssetConflict'), @('Evidence', 'AssetIdHistory'))) {
        $st = $false; $sw = ''
        $sum[$o[0]] += Invoke-SIDataBatchedDelete -Invoke $Invoke -Sql (Get-SIDataPurgeOrphansSql -What $o[1]) -Params $cp -BatchSize ([ref]$batch) -Stopped ([ref]$st) -StopWhy ([ref]$sw) -PinnedMinutes $PinnedMinutes -PinUntil $pinRef
        if ($st) { $sum.Paused = $(if ($sw) { $sw } else { 'a paused index build' }); return [pscustomobject]$sum }
    }
    [pscustomobject]$sum
}

# ------------------------------------------------------------------------------------------------------------------
#  THE FULL ASSET METADATA'S OWN RETENTION (#301, operator 2026-10-05: "3 days should be sufficient")
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataAssetPropertiesPruneSql {
    <#
        One batch of the prune: the full asset metadata (the source-system bags from SI_AssetProperties_CL) is removed
        from sidata.Asset.PropertiesJson when it was collected before @Cutoff ("_siPropertiesAt"), or carries no
        collection time at all (written before the stamp existed, or not refreshed by this sync). The tier attribution
        at the top of the bag (SI_TierSetBy / SI_TierReason / SI_TierClaims -- #244) is KEPT: it is SecurityInsight's
        own data, not the metadata. Nothing on a database without the table. Returns the rows changed.
    #>
    @'
IF OBJECT_ID('sidata.Asset') IS NULL BEGIN SELECT 0; RETURN; END;
UPDATE TOP (@Batch) a SET
    PropertiesJson = CASE
        WHEN JSON_VALUE(a.PropertiesJson, '$.SI_TierSetBy') IS NULL THEN NULL
        WHEN JSON_QUERY(a.PropertiesJson, '$.SI_TierClaims') IS NOT NULL THEN
            JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(N'{}', '$.SI_TierSetBy', JSON_VALUE(a.PropertiesJson, '$.SI_TierSetBy')),
                '$.SI_TierReason', JSON_VALUE(a.PropertiesJson, '$.SI_TierReason')), '$.SI_TierClaims', JSON_QUERY(a.PropertiesJson, '$.SI_TierClaims'))
        ELSE
            JSON_MODIFY(JSON_MODIFY(JSON_MODIFY(N'{}', '$.SI_TierSetBy', JSON_VALUE(a.PropertiesJson, '$.SI_TierSetBy')),
                '$.SI_TierReason', JSON_VALUE(a.PropertiesJson, '$.SI_TierReason')), '$.SI_TierClaims', JSON_VALUE(a.PropertiesJson, '$.SI_TierClaims'))
    END
FROM sidata.Asset a
WHERE a.PropertiesJson IS NOT NULL AND ISJSON(a.PropertiesJson) = 1
  AND EXISTS (SELECT 1 FROM OPENJSON(a.PropertiesJson) k WHERE k.[key] NOT IN (N'SI_TierSetBy', N'SI_TierReason', N'SI_TierClaims', N'_siPropertiesAt'))
  AND (TRY_CONVERT(datetime2(3), JSON_VALUE(a.PropertiesJson, '$._siPropertiesAt'), 127) IS NULL
       OR TRY_CONVERT(datetime2(3), JSON_VALUE(a.PropertiesJson, '$._siPropertiesAt'), 127) < CONVERT(datetime2(3), @Cutoff, 126));
SELECT @@ROWCOUNT;
'@
}

function Get-SIDataAssetPropertiesRetentionDays {
    <# PURE. SI_AssetProperties_RetentionDays from a name -> value map: a whole number, at least 1; anything else = 3. #>
    param([hashtable]$Globals = @{})
    $raw = if ($Globals.ContainsKey('SI_AssetProperties_RetentionDays') -and $null -ne $Globals['SI_AssetProperties_RetentionDays']) { "$($Globals['SI_AssetProperties_RetentionDays'])".Trim() } else { '' }
    $n = 0
    if (-not $raw -or -not [int]::TryParse($raw, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return 3 }
    [Math]::Max(1, $n)
}

function Invoke-SIDataAssetPropertiesPrune {
    <#
        Removes the full asset metadata older than -RetentionDays from the Pro database, in batches: the generic store
        (sidata.AssetMetadata, #408) and the older per-asset bags in sidata.Asset.PropertiesJson. Returns @{ Cutoff;
        RetentionDays; Assets (bags); MetadataRows }. The caller audits it (datasync.assetproperties.prune).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [int]$RetentionDays = 3, [datetime]$Now = [datetime]::UtcNow)
    if ($RetentionDays -lt 1) { $RetentionDays = 1 }
    $cutoff = $Now.ToUniversalTime().AddDays(-$RetentionDays)
    $batch = [long]5000
    # 3.1.83 review round 2: a removal SQL Server refuses beside a paused index build stops there (Paused names the build): the
    # rows past the retention stay and the next pass goes on -- never an error of the data sync
    $st = $false; $sw = ''
    # (scoped review) ONE pin budget for the whole prune -- the bags and the generic store together
    $pinRef = [ref]$null
    $n = Invoke-SIDataBatchedDelete -Invoke $Invoke -Sql (Get-SIDataAssetPropertiesPruneSql) -Params @{ Cutoff = (Format-SIDataSqlTime -Time $cutoff) } -BatchSize ([ref]$batch) -Stopped ([ref]$st) -StopWhy ([ref]$sw) -PinUntil $pinRef
    $paused = if ($st) { if ($sw) { $sw } else { 'a paused index build' } } else { '' }
    # #408: the generic store (sidata.AssetMetadata) by the same cutoff -- at every level, so metadata stored while 'full'
    # was on ages out after it is switched back
    $m = 0L
    if (Get-Command -Name Invoke-SIDataAssetMetadataPrune -ErrorAction SilentlyContinue) {
        $mp = ''
        $m = Invoke-SIDataAssetMetadataPrune -Invoke $Invoke -Cutoff $cutoff -Paused ([ref]$mp) -PinUntil $pinRef
        if ($mp -and -not $paused) { $paused = $mp }
    }
    [pscustomobject]@{ Cutoff = $cutoff; RetentionDays = $RetentionDays; Assets = [long]$n; MetadataRows = [long]$m; Paused = $paused }
}

# ------------------------------------------------------------------------------------------------------------------
#  THE COLLECTIONS' OWN RETENTION (#717, owner 2026-10-16: "it can not grow full" / "i bet it is the old failed runs" /
#  "which can be removed"). Measured at a large install: sidata.Finding 10.9M rows / 30.8 GB, ~1M rows per Risk Analysis
#  run, six collections all still 'Loading' (a stopped run never reaches the step that marks it complete).
#
#  OWNER 2026-11-12 (#1218, replaces the 2026-10-16 "newest complete + ONE before it"): "Last 7 runs" -- "If a database
#  passes 70% full, SI keeps fewer and warns instead of hitting the limit." So What changed, the collection lists and the
#  history pages go back a week. THE KEEP COUNT (Resolve-SIDataKeepCollections): SI_Data_KeepCollections (default 7, never
#  below 2); while the database is at or above 70 % of its maximum one fewer per run (never below 2), said in one plain
#  warning line; below 70 % the setting again. The functions below take it as -KeepCollections (2 when not given -- the
#  old rule, the floor: every product caller passes the install's count).
#
#  THE RULE, per grain (Risk Analysis Detailed = sidata.Collection; Risk Analysis Summary = sidata.SummaryLoad):
#    KEEP     the newest -KeepCollections COMPLETE collections (the newest is what every view shows; the ones before it are
#             what the comparison between runs, the collection lists and the history read); a complete collection whose rows a kept collection's not-complete report shows
#             (sidata.CollectionReportCarry: the last complete result of that report); every collection still 'Loading'
#             that is NEWER than the newest complete one (a run in progress -- one run at a time per install, the pipeline
#             lock -- or one not superseded yet); everything, while no complete collection of the grain exists.
#    REMOVE   the finding rows of every older complete collection, and of every 'Loading' collection OLDER than the
#             newest complete one (abandoned: its run stopped or failed; a newer run of the same grain completed).
#             ALSO (#746, a large install 2026-10-18: six Detailed collections left Loading by stopped or failed runs; an install whose
#             runs keep stopping never gets a complete one, and kept every attempt): a 'Loading' collection older than
#             -StaleDays (7, the longest a pipeline run may take) that is NOT the newest collection of its grain -- a newer
#             run of the same grain started after it -- and whose result is not waiting to be completed by the data sync
#             (RaCompletedAt) is abandoned too, complete collection or not. The newest collection of a grain is never it.
#  WHAT "REMOVE" REMOVES -- the row-level detail, which is the size: the findings (sidata.Finding, the data sync's rows and
#  Risk Analysis' alike -- every row carries its CollectionId), the recommendations, the prepared issue rows
#  (sidata.IssueContext), and what an abandoned run staged (sidata.RaStage / RaDefenderKey). A Summary collection: its
#  rows and impacted assets. WHAT IT KEEPS: the collection row itself, marked (RetiredAt) -- so the data sync never loads
#  it from Log Analytics again and no view lists it -- and every aggregate (the day totals behind the trends, the facets,
#  the departments, the services, the correlation rows, the per-report verdicts behind the row-count comparison). Those
#  go with the collection row when SI_Pro_DataRetentionDays (90) removes it, as before.
#  ABSENCE IS NOT REMEDIATION: nothing here touches the newest collection, the close-loop (vuln.*) or the per-CI lifecycle
#  (sidata.Ci*), so removing an old collection can never close or change a finding of the current one.
#  SAFE BY CONSTRUCTION: the mark refuses (in SQL) a collection that does not have the newer complete collection(s) the
#  rule needs; every delete removes rows only of a MARKED collection; batches on the clustered keys (CollectionId /
#  CollectionTime / RunKey), sized from their measured time. Idempotent: a removal that stopped part way is finished by the
#  next run (the collection is marked and still has rows). Never throws: a failure is said, and the next run tries again.
# ------------------------------------------------------------------------------------------------------------------

$script:SIDataRetiredReady = $false

function Set-SIDataRetiredReady {
    <# Whether the database carries the retention mark (sidata.Collection.RetiredAt) -- the readers below leave marked collections out only then. #>
    param([bool]$Ready)
    $script:SIDataRetiredReady = $Ready
}

function Get-SIDataLiveFilter {
    <# ' AND <alias>RetiredAt IS NULL' when the database carries the mark (Set-SIDataRetiredReady), else '' -- a collection whose rows the retention removed is never derived, resolved, prepared or shown again. #>
    param([string]$Alias = '')
    if ($script:SIDataRetiredReady) { $p = if ($Alias) { $Alias.TrimEnd('.') + '.' } else { '' }; return (' AND {0}RetiredAt IS NULL' -f $p) }
    ''
}

# #1226 (SCALE-3 A) THE BUILD RULE -- one definition for the data sync and the update's key-figures step
. (Join-Path $PSScriptRoot 'SI-DataBuildRule.ps1')

function Get-SIDataRetiredColumnsSql {
    <# The mark on a database set up before it existed: the SAME guarded, additive statements as sql/si-data-schema.sql. Answers 1 when the mark is there. #>
    @'
IF COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL ALTER TABLE sidata.Collection ADD RetiredAt DATETIME2(0) NULL;
IF COL_LENGTH('sidata.Collection', 'RetiredWhy') IS NULL ALTER TABLE sidata.Collection ADD RetiredWhy NVARCHAR(32) NULL;
IF OBJECT_ID('sidata.SummaryLoad') IS NOT NULL AND COL_LENGTH('sidata.SummaryLoad', 'RetiredAt') IS NULL ALTER TABLE sidata.SummaryLoad ADD RetiredAt DATETIME2(0) NULL;
IF OBJECT_ID('sidata.SummaryLoad') IS NOT NULL AND COL_LENGTH('sidata.SummaryLoad', 'RetiredWhy') IS NULL ALTER TABLE sidata.SummaryLoad ADD RetiredWhy NVARCHAR(32) NULL;
SELECT CASE WHEN COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL THEN 1 ELSE 0 END;
'@
}

function Get-SIDataRetiredReadySql {
    "SELECT CASE WHEN COL_LENGTH('sidata.Collection', 'RetiredAt') IS NOT NULL THEN 1 ELSE 0 END"
}

function Get-SIDataRetentionStateSql {
    <#
        Every collection of both grains, newest first per grain: its status, its mark, and -- for a marked one -- whether
        rows are still left (a removal that stopped part way), and Pending = 1 when Risk Analysis' result is in and waits for
        the data sync to complete it (RaCompletedAt). Small: one row per collection; each check is one seek on the clustered
        key. Nothing on a database without the mark.
    #>
    @'
SET NOCOUNT ON;
IF COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL
BEGIN
    SELECT CAST(NULL AS nvarchar(16)) AS Grain, CAST(NULL AS int) AS CollectionId, CAST(NULL AS datetime2(3)) AS CollectionTime, CAST(NULL AS nvarchar(16)) AS Status,
           CAST(NULL AS datetime2(0)) AS RetiredAt, CAST(0 AS int) AS HasRows, CAST(0 AS int) AS Pending, CAST(0 AS int) AS Published, CAST(NULL AS nvarchar(32)) AS RetiredWhy, CAST(0 AS int) AS Untrusted, CAST(NULL AS nvarchar(2000)) AS UntrustedWhy, CAST(0 AS int) AS Deferred WHERE 1 = 0;
    RETURN;
END
DECLARE @pend nvarchar(200) = CASE WHEN COL_LENGTH('sidata.Collection', 'RaCompletedAt') IS NOT NULL THEN N'CASE WHEN c.RaCompletedAt IS NOT NULL THEN 1 ELSE 0 END' ELSE N'0' END;
-- #1226: Untrusted = 1 when the collection's OWN verdict (sidata.CollectionTrust, written by Risk Analysis) says it was built
-- on incomplete source data; no verdict = 0 (a collection from before the verdict existed counts as before)
DECLARE @utD nvarchar(300) = CASE WHEN OBJECT_ID('sidata.CollectionTrust') IS NOT NULL THEN N'CASE WHEN EXISTS (SELECT 1 FROM sidata.CollectionTrust AS t WHERE t.CollectionTime = c.CollectionTime AND t.Grain = N''Detailed'' AND t.Trusted = 0) THEN 1 ELSE 0 END' ELSE N'0' END;
DECLARE @utS nvarchar(300) = CASE WHEN OBJECT_ID('sidata.CollectionTrust') IS NOT NULL THEN N'CASE WHEN EXISTS (SELECT 1 FROM sidata.CollectionTrust AS t WHERE t.CollectionTime = l.CollectionTime AND t.Grain = N''Summary'' AND t.Trusted = 0) THEN 1 ELSE 0 END' ELSE N'0' END;
-- the verdict's own words (why it is not trusted), for the per-collection line
DECLARE @uwD nvarchar(300) = CASE WHEN OBJECT_ID('sidata.CollectionTrust') IS NOT NULL THEN N'(SELECT TOP (1) t.Why FROM sidata.CollectionTrust AS t WHERE t.CollectionTime = c.CollectionTime AND t.Grain = N''Detailed'' AND t.Trusted = 0)' ELSE N'CAST(NULL AS nvarchar(2000))' END;
DECLARE @uwS nvarchar(300) = CASE WHEN OBJECT_ID('sidata.CollectionTrust') IS NOT NULL THEN N'(SELECT TOP (1) t.Why FROM sidata.CollectionTrust AS t WHERE t.CollectionTime = l.CollectionTime AND t.Grain = N''Summary'' AND t.Trusted = 0)' ELSE N'CAST(NULL AS nvarchar(2000))' END;
-- ONE TRUSTED RUN: Published = 1 on the collection of each grain the web app shows (sidata.PublishedRun 'current')
DECLARE @pubD nvarchar(300) = CASE WHEN OBJECT_ID('sidata.PublishedRun') IS NOT NULL THEN N'CASE WHEN EXISTS (SELECT 1 FROM sidata.PublishedRun AS p WHERE p.Name = N''current'' AND p.DetailedCollectionId = c.CollectionId) THEN 1 ELSE 0 END' ELSE N'0' END;
DECLARE @pubS nvarchar(300) = CASE WHEN OBJECT_ID('sidata.PublishedRun') IS NOT NULL THEN N'CASE WHEN EXISTS (SELECT 1 FROM sidata.PublishedRun AS p WHERE p.Name = N''current'' AND p.SummaryCollectionTime = l.CollectionTime) THEN 1 ELSE 0 END' ELSE N'0' END;
-- 3.1.83 scoped review: Deferred = 1 while the collection's load waits beside a paused index build (its deferral mark)
DECLARE @defD nvarchar(300) = CASE WHEN OBJECT_ID('sidata.ViewState') IS NOT NULL THEN N'CASE WHEN EXISTS (SELECT 1 FROM sidata.ViewState AS v WHERE v.Name = N''datasync:deferred:'' + CAST(c.CollectionId AS nvarchar(12))) THEN 1 ELSE 0 END' ELSE N'0' END;
DECLARE @q nvarchar(max) = N'SELECT N''Detailed'' AS Grain, c.CollectionId, c.CollectionTime, c.Status, c.RetiredAt,
       CASE WHEN c.RetiredAt IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId) THEN 1 ELSE 0 END AS HasRows, ' + @pend + N' AS Pending, ' + @pubD + N' AS Published, c.RetiredWhy, ' + @utD + N' AS Untrusted, ' + @uwD + N' AS UntrustedWhy, ' + @defD + N' AS Deferred
FROM sidata.Collection AS c WHERE c.Kind = N''Detailed''';
IF OBJECT_ID('sidata.SummaryLoad') IS NOT NULL AND COL_LENGTH('sidata.SummaryLoad', 'RetiredAt') IS NOT NULL AND OBJECT_ID('sidata.SummaryRow') IS NOT NULL
    SET @q += N'
UNION ALL
SELECT N''Summary'', CAST(NULL AS int), l.CollectionTime, l.Status, l.RetiredAt,
       CASE WHEN l.RetiredAt IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.SummaryRow AS s WHERE s.CollectionTime = l.CollectionTime) THEN 1 ELSE 0 END, 0, ' + @pubS + N', l.RetiredWhy, ' + @utS + N', ' + @uwS + N', 0
FROM sidata.SummaryLoad AS l';
SET @q += N' ORDER BY 1, 3 DESC';
EXEC sp_executesql @q;
'@
}

function Get-SIDataRetentionCarrySql {
    <# Which collection a kept collection's not-complete report shows its last complete rows from (sidata.CollectionReportCarry). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CollectionReportCarry') IS NULL SELECT CAST(NULL AS int) AS CollectionId, CAST(NULL AS int) AS FromCollectionId WHERE 1 = 0;
ELSE SELECT DISTINCT CollectionId, FromCollectionId FROM sidata.CollectionReportCarry WHERE FromCollectionId IS NOT NULL;
'@
}

function Get-SIDataCollectionRetentionPlan {
    <#
        PURE. The rule above, per grain. -Collections: Get-SIDataRetentionStateSql's rows (Grain, CollectionId,
        CollectionTime, Status, RetiredAt, HasRows). -CarryLinks: Get-SIDataRetentionCarrySql's rows. Returns one item per
        collection that is KEPT or acted on -- @{ Grain; CollectionId; CollectionTime; Status; Action; Why; Reason }:
          Keep     never touched (Reason says why)
          Retire   its rows are removed now; Why = 'abandoned' (a 'Loading' collection older than the newest complete one)
                   | 'superseded' (a complete one older than the newest -KeepCollections complete ones)
        -KeepCollections: how many complete collections per grain are kept (#1218; at least 2 whatever is given -- the newest
        and the one before it are never removed; 2 when not given).
          Finish   marked by an earlier run whose removal did not finish -- the rest of its rows are removed now
        A marked collection with no rows left is not listed. The newest complete collection of a grain is never Retire.
        #746: a 'Loading' collection older than -StaleDays before -NowUtc that is not the newest collection of its grain and
        not Pending (its result waits for the data sync) is Retire 'abandoned' too -- also while no collection of the grain
        is complete. -StaleDays 0 = that rule off.
        #816: -IdleStaleHours > 0 -- given ONLY when no pipeline run is running (the caller checked cfg.FlowRun) -- a Detailed
        collection still 'Loading' that started more than that many hours before -NowUtc, not Pending, not the published one,
        is Retire 'stopped run' even when it is the newest collection: no run is writing it. 0 = that rule off.
        #882: -IdleBeforeUtc (instead of -IdleStaleHours) -- the start of the oldest Risk Analysis work that may still be
        writing (Get-SIDataLoadingOwnerFloor): a Detailed collection still loading that started BEFORE it, not Pending, not
        the published one, belongs to no live run -- Retire 'stopped run' (-IdleReason says why). Never a complete one.
    #>
    param([AllowEmptyCollection()][object[]]$Collections = @(), [AllowEmptyCollection()][object[]]$CarryLinks = @(),
          [datetime]$NowUtc = [datetime]::UtcNow, [int]$StaleDays = 7, [double]$IdleStaleHours = 0, $IdleBeforeUtc = $null, [string]$IdleReason = '',
          [int]$KeepCollections = 2)
    # #1218: never below the old rule -- the newest complete collection and the one before it are always kept
    $keepN = [Math]::Max(2, $KeepCollections)
    $g = { param($r, [string]$n) $v = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n] } } elseif ($null -ne $r -and $r.PSObject.Properties[$n]) { $v = $r.$n }; if ($v -is [System.DBNull]) { $null } else { $v } }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in @($Collections)) {
        if ($null -eq $r) { continue }
        $grain = [string](& $g $r 'Grain'); if ($grain -notin 'Detailed', 'Summary') { continue }
        $t = ConvertTo-SIDataUtc (& $g $r 'CollectionTime'); if ($null -eq $t) { continue }
        $id = & $g $r 'CollectionId'
        $rows.Add([pscustomobject]@{ Grain = $grain; CollectionId = $(if ($null -ne $id) { [int]$id } else { $null }); CollectionTime = $t; Status = [string](& $g $r 'Status')
                                     Retired = ($null -ne (& $g $r 'RetiredAt')); HasRows = ([int](& $g $r 'HasRows') -eq 1); Pending = ([int](& $g $r 'Pending') -eq 1)
                                     Published = ([int](& $g $r 'Published') -eq 1)
                                     # #1226: its own verdict says it was built on incomplete source data (no verdict = trusted)
                                     Untrusted = ([int](& $g $r 'Untrusted') -eq 1); UntrustedWhy = [string](& $g $r 'UntrustedWhy')
                                     # #892 B1: when and why it was marked (only a marked one has them)
                                     RetiredAt = (ConvertTo-SIDataUtc (& $g $r 'RetiredAt')); RetiredWhy = [string](& $g $r 'RetiredWhy')
                                     # 3.1.83 scoped review: its load waits beside a paused index build (its deferral mark)
                                     Deferred = ([int](& $g $r 'Deferred') -eq 1) })
    }
    $staleBefore = $null
    if ($StaleDays -gt 0) { $staleBefore = $NowUtc.ToUniversalTime().AddDays(-$StaleDays) }
    # carried-from links: kept collection id -> the collections its reports show rows from
    $from = @{}
    foreach ($l in @($CarryLinks)) {
        if ($null -eq $l) { continue }
        $c = & $g $l 'CollectionId'; $f = & $g $l 'FromCollectionId'
        if ($null -eq $c -or $null -eq $f) { continue }
        $k = [string][int]$c; if (-not $from.ContainsKey($k)) { $from[$k] = New-Object System.Collections.Generic.List[int] }
        $from[$k].Add([int]$f)
    }
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($grain in 'Detailed', 'Summary') {
        $all = @($rows | Where-Object { $_.Grain -eq $grain } | Sort-Object CollectionTime -Descending)
        if (-not $all.Count) { continue }
        $item = { param($x, [string]$action, [string]$why, [string]$reason)
            [pscustomobject]@{ Grain = $x.Grain; CollectionId = $x.CollectionId; CollectionTime = $x.CollectionTime; Status = $x.Status; Action = $action; Why = $why; Reason = $reason
                               RetiredAt = $x.RetiredAt; RetiredWhy = $x.RetiredWhy } }
        # a marked collection whose removal stopped part way is finished, whatever else is decided
        # (#892: the published run's collection is never finished, also when it carries a mark -- the views read it)
        foreach ($x in @($all | Where-Object { $_.Retired -and $_.HasRows })) {
            if ($x.Published) { $out.Add((& $item $x 'Keep' '' 'the published run -- what every view shows; its rows are never removed, also when it carries a mark')); continue }
            $out.Add((& $item $x 'Finish' '' 'its rows were being removed when an earlier run stopped -- the rest is removed now'))
        }
        $live = @($all | Where-Object { -not $_.Retired })
        $completeAll = @($live | Where-Object { $_.Status -eq 'Complete' })
        # #1226: ONLY TRUSTED COLLECTIONS COUNT toward the kept ones -- a complete collection whose own verdict says it was built on
        # incomplete source data never pushes a trusted one out. Fall-back: a grain with NO trusted complete collection keeps
        # the old rule over every complete one (the database never grows without end while every run is untrusted).
        $complete = @($completeAll | Where-Object { -not $_.Untrusted })
        $trustRule = [bool]$complete.Count
        if (-not $trustRule) { $complete = $completeAll }
        # #746: a run that stopped long ago, with a newer run of the same grain after it, is abandoned whether or not any
        # collection is complete -- never the newest collection of the grain, never one whose result waits to be completed
        $newestAny = if ($live.Count) { $live[0].CollectionTime } else { $null }
        $stale = {
            param($x)
            $null -ne $staleBefore -and $x.Status -ne 'Complete' -and -not $x.Pending -and $x.CollectionTime -lt $staleBefore -and $null -ne $newestAny -and $x.CollectionTime -lt $newestAny
        }
        $staleReason = [string]::Format($inv, 'its run stopped or failed more than {0} days ago and a newer run of the same kind started after it -- no run can still be writing it', $StaleDays)
        # #816: no pipeline run is running (the caller's check) -- a Detailed collection still loading after IdleStaleHours is a stopped run's
        $idleBefore = if ($null -ne $IdleBeforeUtc -and $grain -eq 'Detailed') { ([datetime]$IdleBeforeUtc).ToUniversalTime() } elseif ($IdleStaleHours -gt 0 -and $grain -eq 'Detailed') { $NowUtc.ToUniversalTime().AddHours(-$IdleStaleHours) } else { $null }
        $stopped = { param($x) $null -ne $idleBefore -and $x.Status -ne 'Complete' -and -not $x.Pending -and -not $x.Published -and $x.CollectionTime -lt $idleBefore }
        $stoppedReason = if ($null -ne $IdleBeforeUtc -and $IdleReason) { $IdleReason } else { [string]::Format($inv, 'its run stopped before it was complete: it is still loading after {0:0.#} hours and no pipeline run is running', $IdleStaleHours) }
        # 3.1.83 scoped review: a collection whose load WAITS beside a paused index build is never removed here -- kept until it is
        # loaded or removed by hand (the data sync names it once it is older than the look-back)
        $deferredWhy = 'its load waits for the next data sync (deferred beside a paused index build) -- kept until it is loaded or removed by hand'
        foreach ($x in @($live | Where-Object { $_.Deferred -and $_.Status -ne 'Complete' })) { $out.Add((& $item $x 'Keep' '' $deferredWhy)) }
        $live = @($live | Where-Object { -not ($_.Deferred -and $_.Status -ne 'Complete') })
        if (-not $complete.Count) {
            foreach ($x in $live) {
                if (& $stale $x) { $out.Add((& $item $x 'Retire' 'abandoned' $staleReason)); continue }
                if (& $stopped $x) { $out.Add((& $item $x 'Retire' 'stopped run' $stoppedReason)); continue }
                $out.Add((& $item $x 'Keep' '' 'no collection of this kind is complete yet -- nothing is removed until one is, or until a stopped run is older than the longest run may take'))
            }
            continue
        }
        $newest = $complete[0]
        $keep = @{}
        $keep[[string]$newest.CollectionTime.Ticks] = 'the newest complete collection -- what every view shows'
        # #1218: the newest -KeepCollections complete ones (What changed, the collection lists and the history read them)
        for ($ki = 1; $ki -lt [Math]::Min($keepN, $complete.Count); $ki++) {
            $keep[[string]$complete[$ki].CollectionTime.Ticks] = [string]::Format($inv, 'one of the newest {0} complete collections -- What changed, the collection lists and the history read it', $keepN)
        }
        # ONE TRUSTED RUN: the published run's collection is what every view shows -- kept, however many newer ones there are
        foreach ($x in @($completeAll | Where-Object { $_.Published })) { $keep[[string]$x.CollectionTime.Ticks] = 'the published run -- what every view shows' }
        # #1226 (Invardia 2026-11-13, the owner's "previous failed/incomplete collections must not be sent in -- they must be
        # pruned"): AT MOST ONE untrusted collection is kept -- the newest, when it is newer than the newest trusted one: for
        # diagnosis and for what the next run carries from; never shown, never sent. Every other untrusted one is removed (a
        # collection a kept one carries rows from is kept by the carried-from rule below, by name, not by a count).
        if ($trustRule) {
            foreach ($x in @($completeAll | Where-Object { $_.Untrusted -and $_.CollectionTime -gt $newest.CollectionTime } | Select-Object -First 1)) {
                if (-not $keep.ContainsKey([string]$x.CollectionTime.Ticks)) { $keep[[string]$x.CollectionTime.Ticks] = 'not trusted (built on incomplete source data), the newest such collection -- kept for diagnosis and for what the next run carries from; never shown, never sent' }
            }
        }
        # the collections a kept collection's not-complete reports show their last complete rows from (Detailed only), and theirs
        if ($grain -eq 'Detailed') {
            $byId = @{}; foreach ($x in $completeAll) { if ($null -ne $x.CollectionId) { $byId[[string]$x.CollectionId] = $x } }
            $changed = $true
            while ($changed) {
                $changed = $false
                foreach ($x in @($completeAll | Where-Object { $keep.ContainsKey([string]$_.CollectionTime.Ticks) })) {
                    if ($null -eq $x.CollectionId -or -not $from.ContainsKey([string]$x.CollectionId)) { continue }
                    foreach ($fid in $from[[string]$x.CollectionId]) {
                        $src = $byId[[string]$fid]
                        if ($src -and -not $keep.ContainsKey([string]$src.CollectionTime.Ticks)) {
                            $keep[[string]$src.CollectionTime.Ticks] = [string]::Format($inv, 'a report of the kept collection of {0:yyyy-MM-dd HH:mm} UTC shows its last complete rows from here', $x.CollectionTime)
                            $changed = $true
                        }
                    }
                }
            }
        }
        foreach ($x in $live) {
            $k = [string]$x.CollectionTime.Ticks
            if ($keep.ContainsKey($k)) { $out.Add((& $item $x 'Keep' '' $keep[$k])); continue }
            if ($x.Status -ne 'Complete') {
                if ($x.CollectionTime -ge $newest.CollectionTime) {
                    if (& $stale $x) { $out.Add((& $item $x 'Retire' 'abandoned' $staleReason)); continue }
                    if (& $stopped $x) { $out.Add((& $item $x 'Retire' 'stopped run' $stoppedReason)); continue }
                    $out.Add((& $item $x 'Keep' '' 'still loading and newer than the newest complete collection -- a run in progress is never removed')); continue
                }
                $out.Add((& $item $x 'Retire' 'abandoned' ([string]::Format($inv, 'its run stopped or failed before it was complete; the newer collection of {0:yyyy-MM-dd HH:mm} UTC is complete', $newest.CollectionTime))))
                continue
            }
            # #1226: an untrusted complete collection older than the newest trusted one: never shown, never counted -- removed
            if ($trustRule -and $x.Untrusted) {
                $why = if ($x.CollectionTime -gt $newest.CollectionTime) { 'built on incomplete source data, and a newer collection like it is the one kept' }
                       else { [string]::Format($inv, 'built on incomplete source data; the newer trusted collection of {0:yyyy-MM-dd HH:mm} UTC replaces it', $newest.CollectionTime) }
                # (Invardia 2026-11-13) the line at removal names the collection's OWN verdict, so a read-back shows which went and why
                if ("$($x.UntrustedWhy)".Trim()) { $why += ('; its run''s own verdict: {0}' -f "$($x.UntrustedWhy)".Trim()) }
                $out.Add((& $item $x 'Retire' 'untrusted' $why))
                continue
            }
            $out.Add((& $item $x 'Retire' 'superseded' ([string]::Format($inv, 'older than the newest {0} complete collections', $keepN))))
        }
    }
    , $out.ToArray()
}

function Get-SIDataRetireMarkSql {
    <#
        Marks ONE collection retired (its rows are removed next). The database itself refuses -- answers 0 -- unless newer
        COMPLETE collections of the same grain exist that are not marked: one for a 'Loading' collection, two for a complete
        one. So the newest complete collection, and a run still loading after it, can never be marked whatever the caller
        asks. A Detailed collection also leaves the collection views' list (ViewsReadyAt). Answers 1 when marked.
        #746: a NOT complete collection is also accepted when it is older than @StaleBefore (ISO text; '' = never) and a
        newer, unmarked collection of the same grain exists -- so the newest collection of a grain is never marked this way.
        #816 -Idle (Detailed; the caller found no pipeline run running): a NOT complete collection that started before
        @IdleBefore (ISO text) and whose Risk Analysis result does not wait for the data sync (RaCompletedAt) is accepted too --
        the newest one included: no run is writing it. Never the published run's collection, never a complete one.
    #>
    param([Parameter(Mandatory)][ValidateSet('Detailed', 'Summary')][string]$Grain, [switch]$Idle)
    if ($Grain -eq 'Summary') {
        $sum = @'
SET NOCOUNT ON;
DECLARE @stale datetime2(3) = TRY_CONVERT(datetime2(3), NULLIF(@StaleBefore, N''), 126);
{TRUST}-- ONE TRUSTED RUN: the published run's Summary is never marked, whatever the caller asks (in ONE transaction
-- under the publisher's app lock, the pointer checked again in the UPDATE)
SET XACT_ABORT ON;
BEGIN TRANSACTION;
DECLARE @pubT datetime2(3) = NULL;
IF OBJECT_ID('sidata.PublishedRun') IS NOT NULL
BEGIN
    DECLARE @lk int;
    EXEC @lk = sp_getapplock @Resource = N'sidata.PublishedRun', @LockMode = N'Shared', @LockOwner = N'Transaction', @LockTimeout = 60000;
    IF @lk < 0 BEGIN ROLLBACK TRANSACTION; SELECT 0; RETURN; END
    EXEC sp_executesql N'SELECT @p = SummaryCollectionTime FROM sidata.PublishedRun WHERE Name = N''current''', N'@p datetime2(3) OUTPUT', @p = @pubT OUTPUT;
    IF @pubT = CONVERT(datetime2(3), @CollectionTime, 126) BEGIN ROLLBACK TRANSACTION; SELECT 0; RETURN; END
END
UPDATE l SET RetiredAt = SYSUTCDATETIME(), RetiredWhy = LEFT(@Why, 32)
FROM sidata.SummaryLoad AS l
WHERE l.CollectionTime = CONVERT(datetime2(3), @CollectionTime, 126) AND l.RetiredAt IS NULL AND (@pubT IS NULL OR l.CollectionTime <> @pubT)
  AND ({GUARD}
    OR (l.Status <> N'Complete' AND @stale IS NOT NULL AND l.CollectionTime < @stale
        AND EXISTS (SELECT 1 FROM sidata.SummaryLoad AS y WHERE y.RetiredAt IS NULL AND y.CollectionTime > l.CollectionTime)));
DECLARE @n int = @@ROWCOUNT;
COMMIT TRANSACTION;
SELECT @n;
'@
        return $sum.Replace('{TRUST}', (Get-SIDataRetireTrustSql -Part Declare -Grain 'Summary')).Replace('{GUARD}', (Get-SIDataRetireTrustSql -Part Guard -Grain 'Summary'))
    }
    $idleDeclare = ''; $idleCase = ''
    if ($Idle) {
        $idleDeclare = @'
DECLARE @idle datetime2(3) = TRY_CONVERT(datetime2(3), NULLIF(@IdleBefore, N''), 126);
DECLARE @pending bit = 0;
IF COL_LENGTH('sidata.Collection', 'RaCompletedAt') IS NOT NULL
    EXEC sp_executesql N'SELECT @p = CASE WHEN RaCompletedAt IS NOT NULL THEN 1 ELSE 0 END FROM sidata.Collection WHERE CollectionId = @c', N'@c int, @p bit OUTPUT', @c = @c, @p = @pending OUTPUT;

'@
        $idleCase = "`n    OR (c.Status <> N'Complete' AND @idle IS NOT NULL AND @pending = 0 AND c.CollectionTime < @idle)"
    }
    $sql = @'
SET NOCOUNT ON;
DECLARE @c int = CONVERT(int, @CollectionId);
DECLARE @stale datetime2(3) = TRY_CONVERT(datetime2(3), NULLIF(@StaleBefore, N''), 126);
{IDLE}-- ONE TRUSTED RUN: the published run's collection is never marked, whatever the caller asks. The mark and
-- the publisher never interleave -- the pointer is read and the mark made in ONE transaction under the publisher's own app lock
-- (shared here; sidata.PublishedRunSet takes it exclusive before it reads a collection's mark and moves the pointer), and the
-- pointer is checked again in the UPDATE itself.
SET XACT_ABORT ON;
BEGIN TRANSACTION;
DECLARE @pub int = NULL;
IF OBJECT_ID('sidata.PublishedRun') IS NOT NULL
BEGIN
    DECLARE @lk int;
    EXEC @lk = sp_getapplock @Resource = N'sidata.PublishedRun', @LockMode = N'Shared', @LockOwner = N'Transaction', @LockTimeout = 60000;
    IF @lk < 0 BEGIN ROLLBACK TRANSACTION; SELECT 0; RETURN; END
    EXEC sp_executesql N'SELECT @p = DetailedCollectionId FROM sidata.PublishedRun WHERE Name = N''current''', N'@p int OUTPUT', @p = @pub OUTPUT;
    IF @pub = @c BEGIN ROLLBACK TRANSACTION; SELECT 0; RETURN; END
END
-- #1323 data-quality review 2 (2026-11-23): a collection a carry is working on is never marked -- the source a carry mark
-- pins ('xc:<collection>:<report>' = 'f=<source>;l=...') and the collection being completed ('carry:<collection>'). Retiring
-- a pinned source would leave the carry with nothing to read back: the report carried empty.
IF OBJECT_ID('sidata.ViewState') IS NOT NULL
BEGIN
    DECLARE @pin bit = 0;
    EXEC sp_executesql N'SELECT @p = CASE WHEN EXISTS (SELECT 1 FROM sidata.ViewState AS v WITH (UPDLOCK, HOLDLOCK)
        WHERE (v.Name LIKE N''xc:%'' AND v.Value LIKE N''f=%'' AND TRY_CONVERT(int, SUBSTRING(v.Value, 3, IIF(CHARINDEX(N'';'', v.Value + N'';'') > 3, CHARINDEX(N'';'', v.Value + N'';'') - 3, 0))) = @c)
           OR v.Name = N''carry:'' + CONVERT(nvarchar(20), @c)) THEN 1 ELSE 0 END', N'@c int, @p bit OUTPUT', @c = @c, @p = @pin OUTPUT;
    IF @pin = 1 BEGIN ROLLBACK TRANSACTION; SELECT 0; RETURN; END
END
UPDATE c SET RetiredAt = SYSUTCDATETIME(), RetiredWhy = LEFT(@Why, 32)
FROM sidata.Collection AS c
WHERE c.CollectionId = @c AND c.Kind = N'Detailed' AND c.RetiredAt IS NULL AND (@pub IS NULL OR c.CollectionId <> @pub)
  AND ({GUARD}
    OR (c.Status <> N'Complete' AND @stale IS NOT NULL AND c.CollectionTime < @stale
        AND EXISTS (SELECT 1 FROM sidata.Collection AS y WHERE y.Kind = N'Detailed' AND y.RetiredAt IS NULL AND y.CollectionTime > c.CollectionTime)){CASE});
DECLARE @n int = @@ROWCOUNT;
IF @n > 0 AND COL_LENGTH('sidata.Collection', 'ViewsReadyAt') IS NOT NULL
    EXEC sp_executesql N'UPDATE sidata.Collection SET ViewsReadyAt = NULL WHERE CollectionId = @c', N'@c int', @c = @c;
COMMIT TRANSACTION;
SELECT @n;
'@
    $sql.Replace('{IDLE}', ($idleDeclare + (Get-SIDataRetireTrustSql -Part Declare -Grain 'Detailed'))).Replace('{CASE}', $idleCase).Replace('{GUARD}', (Get-SIDataRetireTrustSql -Part Guard -Grain 'Detailed'))
}

function Get-SIDataRetireTrustSql {
    <#
        #1226 ONLY TRUSTED COLLECTIONS COUNT -- the database's own half of the rule (Get-SIDataCollectionRetentionPlan). -Part
        Declare: @ut, the collections of the grain whose own verdict (sidata.CollectionTrust) says untrusted (none when the table
        is not there: every collection counts, as before). -Part Guard: the mark is accepted for
          a TRUSTED complete collection      -- only with 2 newer trusted complete ones not marked;
          an UNTRUSTED complete collection   -- with 1 newer complete one of any kind (at most one untrusted collection is kept:
                                                the newest; the newest complete collection of a grain is never marked);
          a collection not complete          -- with 1 newer complete one (the old rule).
        The guard reads the outer alias of the mark's UPDATE: c (Detailed, sidata.Collection) or l (Summary, sidata.SummaryLoad).
    #>
    param([Parameter(Mandatory)][ValidateSet('Declare', 'Guard')][string]$Part, [Parameter(Mandatory)][ValidateSet('Detailed', 'Summary')][string]$Grain)
    if ($Part -eq 'Declare') {
        return @"
DECLARE @ut TABLE (CollectionTime datetime2(3) NOT NULL PRIMARY KEY);
IF OBJECT_ID('sidata.CollectionTrust') IS NOT NULL
    INSERT @ut (CollectionTime) EXEC sp_executesql N'SELECT DISTINCT CollectionTime FROM sidata.CollectionTrust WHERE Grain = N''$Grain'' AND Trusted = 0';

"@
    }
    if ($Grain -eq 'Detailed') { $o = 'c'; $from = "sidata.Collection AS x WHERE x.Kind = N'Detailed' AND x.Status = N'Complete' AND x.RetiredAt IS NULL AND x.CollectionTime > c.CollectionTime" }
    else { $o = 'l'; $from = "sidata.SummaryLoad AS x WHERE x.Status = N'Complete' AND x.RetiredAt IS NULL AND x.CollectionTime > l.CollectionTime" }
    $trustedNewer = "(SELECT COUNT(*) FROM $from AND NOT EXISTS (SELECT 1 FROM @ut AS u2 WHERE u2.CollectionTime = x.CollectionTime))"
    $anyNewer = "(SELECT COUNT(*) FROM $from)"
    $isUt = "EXISTS (SELECT 1 FROM @ut AS u WHERE u.CollectionTime = $o.CollectionTime)"
    "(($o.Status = N'Complete' AND NOT $isUt AND $trustedNewer >= 2)`n      OR ($o.Status = N'Complete' AND $isUt AND $anyNewer >= 1)`n      OR ($o.Status <> N'Complete' AND $anyNewer >= 1))"
}

$script:SIDataRetireTables = [ordered]@{
    # removed in this order: the finding rows LAST, so a removal that stops part way still shows as rows left (HasRows)
    Detailed = @('IssueContext', 'RaStage', 'RaDefenderKey', 'Recommendation', 'Finding')
    Summary  = @('RaStage', 'RaDefenderKey', 'SummaryAsset', 'SummaryRow')
}

function Get-SIDataRetireBatchSql {
    <#
        One batch of one MARKED collection's rows of one table (from an allow-list, never input): 'DELETE TOP (@Batch) ...;
        SELECT @@ROWCOUNT'. Every statement removes rows only while the collection is marked, on the table's clustered key.
        A table the database does not have answers 0.
        #892 (review B1) -DataSyncMarkedBefore (Detailed; while a pipeline run is going): only while the mark is one the data
        sync made (superseded / abandoned) BEFORE @MarkedBefore (ISO text: the running run's start).
    #>
    param([Parameter(Mandatory)][ValidateSet('Detailed', 'Summary')][string]$Grain,
          [Parameter(Mandatory)][ValidateSet('IssueContext', 'RaStage', 'RaDefenderKey', 'Recommendation', 'Finding', 'SummaryAsset', 'SummaryRow')][string]$Table,
          [switch]$DataSyncMarkedBefore)
    $since = if ($DataSyncMarkedBefore -and $Grain -eq 'Detailed') { " AND m.RetiredAt < CONVERT(datetime2(0), @MarkedBefore, 126) AND m.RetiredWhy IN (N'superseded', N'abandoned', N'stopped run', N'untrusted')" } else { '' }
    $marked = if ($Grain -eq 'Summary') { "EXISTS (SELECT 1 FROM sidata.SummaryLoad AS m WHERE m.CollectionTime = CONVERT(datetime2(3), @CollectionTime, 126) AND m.RetiredAt IS NOT NULL)" }
              else { "EXISTS (SELECT 1 FROM sidata.Collection AS m WHERE m.CollectionId = CONVERT(int, @CollectionId) AND m.Kind = N'Detailed' AND m.RetiredAt IS NOT NULL$since)" }
    $where = switch ($Table) {
        { $_ -in 'RaStage', 'RaDefenderKey' } { 'RunKey = @RunKey' }
        { $_ -in 'SummaryAsset', 'SummaryRow' } { 'CollectionTime = CONVERT(datetime2(3), @CollectionTime, 126)' }
        default { 'CollectionId = CONVERT(int, @CollectionId)' }
    }
    "IF OBJECT_ID('sidata.$Table') IS NULL BEGIN SELECT 0; RETURN; END; DELETE TOP (@Batch) FROM sidata.$Table WHERE $where AND $marked; SELECT @@ROWCOUNT;"
}

# #892 the two large tables of a MARKED Detailed collection are removed in KEY RANGES on their clustered key (CollectionId,
# <row id>): each statement works out the end of its range first, then removes exactly that range -- so a batch never scans
# the ghost rows of the batches before it, and a removal that is stopped goes on from the collection's first row left.
$script:SIDataRetireRangeKeys = [ordered]@{ Finding = 'FindingId'; Recommendation = 'RecommendationRowId' }
# the mark every range statement carries (the collection marked; with @mb, only a mark the data sync made before it) -- the range
# driver's own text (kept byte for byte in its statement; a test holds the two equal), used by the bounds of several ranges and each
# of those ranges (@c, @mb declared by the statement)
$script:SIDataRetireMarkExpr = "EXISTS (SELECT 1 FROM sidata.Collection AS m WHERE m.CollectionId = @c AND m.Kind = N'Detailed' AND m.RetiredAt IS NOT NULL AND (@mb IS NULL OR (m.RetiredAt < @mb AND m.RetiredWhy IN (N'superseded', N'abandoned', N'stopped run', N'untrusted'))))"
# the time one range (or one wave of ranges at once) aims at: the next range's size follows it (Get-SIDataNextSize); a wake-up's
# removal ends two of them before the next wake-up (Get-SIDataHousekeepingWindow)
$script:SIDataRetireAimMs = 5000
# #1754 (3.1.110): with nothing going and the clean-up well ahead of the next run, it works only a SHARE of the time (a breath
# after each wave) aimed to be done by a fixed point part way to that run. STARTING VALUES, to be tuned from the database's
# load measured at an install after release -- never a cap on the work: the share only ever rises to the full pace, and after
# the aim the full pace and today's width apply.
#   AimFraction  the aim lies this far between the first wake-up of a backlog and the next scheduled run (1/2)
#   MinShare     the least share: the removal always moves on (0.1)
#   BreathStepMs a breath is taken in steps of at most this long, asking between steps whether a job started
$script:SIDataHousekeepingAimFraction = 0.5
$script:SIDataHousekeepingMinShare = 0.1
$script:SIDataHousekeepingBreathStepMs = 15000

function Get-SIDataRetireRangeSql {
    <#
        ONE KEY RANGE of one MARKED Detailed collection's rows of -Table (Finding | Recommendation, an allow-list, never input).
        Answers ONE row: N (rows removed), Hi (the range's last row id; NULL = nothing is left), Refused (1 = the database
        refused: nothing removed although the caller asked), Cap (the most rows one range may take).
          * @MarkedBefore (ISO text, '' = not asked; review B1): only a mark the data sync made (superseded / abandoned) before
            it -- the running pipeline run's start, so nothing in that run can be writing the collection;
          * the range is never larger than @Cap: below SQL Server's lock escalation (5,000 locks of one statement), counting
            one lock in EVERY index of the table (review S5) -- a range never turns into a table lock that holds a run's writes;
          * @After = 0 starts at the collection's first row (one seek on the clustered key; review M4);
          * the published run's collection is refused INSIDE the DELETE, and the range runs under the publisher's own app lock
            (shared; sidata.PublishedRunSet takes it exclusive), so a publish never interleaves with a range (review S4);
          * the DELETE carries the mark (and the B1 condition) again.
    #>
    param([Parameter(Mandatory)][ValidateSet('Finding', 'Recommendation')][string]$Table)
    $k = $script:SIDataRetireRangeKeys[$Table]
    $mark = "EXISTS (SELECT 1 FROM sidata.Collection AS m WHERE m.CollectionId = @c AND m.Kind = N'Detailed' AND m.RetiredAt IS NOT NULL AND (@mb IS NULL OR (m.RetiredAt < @mb AND m.RetiredWhy IN (N'superseded', N'abandoned', N'stopped run', N'untrusted'))))"
    $markQ = $mark.Replace("'", "''")
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @c int = CONVERT(int, @CollectionId); DECLARE @lo bigint = CONVERT(bigint, @After); DECLARE @hi bigint = NULL; DECLARE @n bigint = 0;
DECLARE @mb datetime2(0) = TRY_CONVERT(datetime2(0), NULLIF(@MarkedBefore, N''), 126);
IF OBJECT_ID('sidata.$Table') IS NULL OR NOT $mark
BEGIN SELECT CAST(0 AS bigint) AS N, CAST(NULL AS bigint) AS Hi, CAST(1 AS int) AS Refused, CAST(0 AS int) AS Cap; RETURN; END
DECLARE @ix int = (SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID('sidata.$Table') AND index_id > 0 AND is_hypothetical = 0 AND is_disabled = 0);
DECLARE @cap int = 4000 / CASE WHEN @ix < 1 THEN 1 ELSE @ix END;
IF @cap < 1 SET @cap = 1;
DECLARE @take int = TRY_CONVERT(int, @Batch);
IF @take IS NULL OR @take < 1 OR @take > @cap SET @take = @cap;
IF @lo <= 0 SELECT @lo = ISNULL(MIN($k) - 1, 0) FROM sidata.$Table WHERE CollectionId = @c;
BEGIN TRANSACTION;
IF OBJECT_ID('sidata.PublishedRun') IS NOT NULL
BEGIN
    DECLARE @lk int;
    EXEC @lk = sp_getapplock @Resource = N'sidata.PublishedRun', @LockMode = N'Shared', @LockOwner = N'Transaction', @LockTimeout = 10000;
    IF @lk < 0 BEGIN ROLLBACK TRANSACTION; SELECT CAST(0 AS bigint) AS N, CAST(NULL AS bigint) AS Hi, CAST(1 AS int) AS Refused, @cap AS Cap; RETURN; END
END
SELECT @hi = MAX(x.$k) FROM (SELECT TOP (@take) $k FROM sidata.$Table WHERE CollectionId = @c AND $k > @lo ORDER BY $k) AS x;
IF @hi IS NULL BEGIN COMMIT TRANSACTION; SELECT CAST(0 AS bigint) AS N, CAST(NULL AS bigint) AS Hi, CAST(0 AS int) AS Refused, @cap AS Cap; RETURN; END
IF OBJECT_ID('sidata.PublishedRun') IS NOT NULL
    EXEC sp_executesql N'DELETE FROM sidata.$Table WHERE CollectionId = @c AND $k > @lo AND $k <= @hi
  AND $markQ
  AND NOT EXISTS (SELECT 1 FROM sidata.PublishedRun AS p WHERE p.Name = N''current'' AND p.DetailedCollectionId = @c);
SET @n = @@ROWCOUNT;', N'@c int, @lo bigint, @hi bigint, @mb datetime2(0), @n bigint OUTPUT', @c = @c, @lo = @lo, @hi = @hi, @mb = @mb, @n = @n OUTPUT;
ELSE
BEGIN
    DELETE FROM sidata.$Table WHERE CollectionId = @c AND $k > @lo AND $k <= @hi AND $mark;
    SET @n = @@ROWCOUNT;
END
COMMIT TRANSACTION;
SELECT @n AS N, @hi AS Hi, CASE WHEN @n = 0 THEN 1 ELSE 0 END AS Refused, @cap AS Cap;
"@
}

function Invoke-SIDataRetireRangeDelete {
    <#
        #892 Removes one marked Detailed collection's rows of -Table range by range (Get-SIDataRetireRangeSql) until nothing
        is left, the database refuses, or -DeadlineUtc is reached (no new range after it -- checked after the pacing pause,
        review M7; the next call goes on from what is left). -MarkedBeforeUtc (review B1): only a mark the data sync made
        before it. Each range's size follows the last one's measured time (Get-SIDataNextSize, aim -TargetMs), never above the
        database's own cap (below lock escalation), and the database's load paces them (Invoke-SISqlPacing -Housekeeping: the
        removal waits until the database is calm -- below the LOW mark once it reached the HIGH one -- never past
        -DeadlineUtc, and the first range of a wake-up always runs). A measurement, never a limit on the work.
        -ShouldStop (the clean-up as housekeeping): asked before EVERY range; a non-empty answer (why) stops the removal there
        (Stopped, StopWhy) -- the next wake-up goes on from the collection's first row left.
        Returns @{ Rows; Done ($true = nothing left); Refused ($true = the database refused); Stopped; StopWhy }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][ValidateSet('Finding', 'Recommendation')][string]$Table,
          [Parameter(Mandatory)][string]$CollectionId, [ref]$BatchSize, [long]$TargetMs = 5000, [datetime]$DeadlineUtc = [datetime]::MaxValue,
          $MarkedBeforeUtc = $null, [scriptblock]$ShouldStop)
    $sql = Get-SIDataRetireRangeSql -Table $Table
    $mbText = if ($null -ne $MarkedBeforeUtc) { Format-SIDataSqlTime -Time ([datetime]$MarkedBeforeUtc).ToUniversalTime() } else { '' }
    $size = [long]5000; if ($BatchSize -and $BatchSize.Value -gt 0) { $size = [long]$BatchSize.Value }
    $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
    $after = '0'; $total = 0L; $done = $false; $refused = $false; $stopWhy = ''
    $g = { param($r, [string]$n) $v = $null
           if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n] } }
           elseif ($r -is [System.Data.DataRow]) { $v = $r[$n] }
           elseif ($null -ne $r -and $r.PSObject.Properties[$n]) { $v = $r.$n }
           if ($v -is [System.DBNull]) { $null } else { $v } }
    while ($true) {
        # housekeeping: waits until the database is calm (never past the deadline); the first range of a wake-up always runs
        if ($paced) {
            $pace = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Housekeeping -DeadlineUtc $DeadlineUtc
            if ($pace.Shrink) { $size = [Math]::Max(1L, [long][Math]::Floor($size / 2)) }
            if ($pace.PSObject.Properties['Deadline'] -and $pace.Deadline) { break }
        }
        if ([datetime]::UtcNow -ge $DeadlineUtc) { break }
        # housekeeping: no new range once a run, a data sync or a data out has started (asked right before the statement)
        if ($ShouldStop) {
            $w = ''; try { $w = [string](& $ShouldStop) } catch { $w = ('whether a job started could not be read ({0})' -f $_.Exception.Message) }
            if ($w) { $stopWhy = $w; break }
        }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $row = @(@(& $Invoke $sql @{ CollectionId = $CollectionId; After = $after; Batch = $size; MarkedBefore = $mbText } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        $sw.Stop(); $lastMs = $sw.ElapsedMilliseconds
        $nv = & $g $row 'N'; $hi = & $g $row 'Hi'; $rf = & $g $row 'Refused'; $cap = & $g $row 'Cap'
        if ($null -ne $nv) { $total += [long]$nv }
        if ($null -ne $rf -and [int]$rf -eq 1) { $refused = $true; break }
        if ($null -eq $hi) { $done = $true; break }
        $after = ([long]$hi).ToString([Globalization.CultureInfo]::InvariantCulture)
        $size = Get-SIDataNextSize -Current $size -ElapsedMs $lastMs -TargetMs $TargetMs -Minimum 1
        # the database's cap is the most a range takes: a larger asked size only shows up as the same cap
        if ($null -ne $cap -and [long]$cap -gt 0 -and $size -gt [long]$cap) { $size = [long]$cap }
    }
    if ($BatchSize) { $BatchSize.Value = $size }
    [pscustomobject]@{ Rows = $total; Done = $done; Refused = $refused; Stopped = [bool]$stopWhy; StopWhy = $stopWhy }
}

# ------------------------------------------------------------------------------------------------------------------
#  SEVERAL KEY RANGES AT ONCE (owner 2026-11-10: "the data clean-up can be millions of rows" / "maybe it can run on different
#  cores ... or can scale. just make sure that it finishes before next runs so we dont get to far behind"). One Azure SQL
#  database cannot reserve cores per caller, so the removal decides WHEN it runs (the wake-ups with nothing going) and HOW
#  HARD it pushes: the large tables of a marked Detailed collection go in disjoint key ranges, several at once, each on its
#  own connection (Invoke-SIDataParallelRanges, the field fill's helper with its watchdog), as many as the deadline asks
#  (Get-SIDataHousekeepingPacePlan) and never more than the database's cores (Get-SIDataFillWorkers); one fewer each time
#  the database's load holds the clean-up back (the housekeeping pacing), back up again once it is calm. Each range is the
#  same guarded statement as the range driver's: marked, the data sync's mark before the run start, never the published
#  one, under the publisher's lock, below lock escalation -- idempotent, so a range done twice removes nothing more.
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataRetireBoundsSql {
    <#
        The ends of the next ranges of ONE marked Detailed collection's rows of -Table (Finding | Recommendation): at most
        @Ranges ranges after @After (0 = the collection's first row), each of at most @Batch rows and never more than the
        database's cap (below lock escalation, one lock in every index -- the range driver's rule). Rows: Hi (a range's last
        key, in order), Refused (1 = not marked as asked: no range), Cap, Lo (where the first range starts). No row = nothing
        left. A read only.
    #>
    param([Parameter(Mandatory)][ValidateSet('Finding', 'Recommendation')][string]$Table)
    $k = $script:SIDataRetireRangeKeys[$Table]
    $mark = $script:SIDataRetireMarkExpr
    @"
SET NOCOUNT ON;
DECLARE @c int = CONVERT(int, @CollectionId); DECLARE @lo bigint = CONVERT(bigint, @After);
DECLARE @mb datetime2(0) = TRY_CONVERT(datetime2(0), NULLIF(@MarkedBefore, N''), 126);
IF OBJECT_ID('sidata.$Table') IS NULL OR NOT $mark
BEGIN SELECT CAST(NULL AS bigint) AS Hi, CAST(1 AS int) AS Refused, CAST(0 AS int) AS Cap, CAST(0 AS bigint) AS Lo; RETURN; END
DECLARE @ix int = (SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID('sidata.$Table') AND index_id > 0 AND is_hypothetical = 0 AND is_disabled = 0);
DECLARE @cap int = 4000 / CASE WHEN @ix < 1 THEN 1 ELSE @ix END;
IF @cap < 1 SET @cap = 1;
DECLARE @take int = TRY_CONVERT(int, @Batch);
IF @take IS NULL OR @take < 1 OR @take > @cap SET @take = @cap;
DECLARE @n int = TRY_CONVERT(int, @Ranges);
IF @n IS NULL OR @n < 1 SET @n = 1;
IF @lo <= 0 SELECT @lo = ISNULL(MIN($k) - 1, 0) FROM sidata.$Table WHERE CollectionId = @c;
SELECT x.k AS Hi, CAST(0 AS int) AS Refused, @cap AS Cap, @lo AS Lo
FROM (SELECT a.k, ROW_NUMBER() OVER (ORDER BY a.k) AS rn, COUNT(*) OVER () AS cnt
      FROM (SELECT TOP (@n * @take) $k AS k FROM sidata.$Table WHERE CollectionId = @c AND $k > @lo ORDER BY $k) AS a) AS x
WHERE x.rn % @take = 0 OR x.rn = x.cnt
ORDER BY x.k;
"@
}

function Get-SIDataRetireSpanSql {
    <#
        ONE range (@After, @Upto] of ONE marked Detailed collection's rows of -Table -- the statement each of several ranges at
        once runs (Invoke-SIDataParallelRanges: @CollectionId, @After, @Upto, @MarkedBefore). Answers ONE number: the rows
        removed, or -1 = the database refused (not marked as asked, the published run's collection, or the publisher's lock
        not had). The same guards as the range driver's statement: the mark (and the data sync's mark before @MarkedBefore),
        the published collection refused inside the DELETE under the publisher's own lock (shared), and never more rows than
        the cap below lock escalation -- the range is cut to the cap's first rows by the database itself.
    #>
    param([Parameter(Mandatory)][ValidateSet('Finding', 'Recommendation')][string]$Table)
    $k = $script:SIDataRetireRangeKeys[$Table]
    $mark = $script:SIDataRetireMarkExpr
    $markQ = $mark.Replace("'", "''")
    @"
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @c int = CONVERT(int, @CollectionId); DECLARE @lo bigint = CONVERT(bigint, @After); DECLARE @hi bigint = CONVERT(bigint, @Upto); DECLARE @n bigint = 0;
DECLARE @mb datetime2(0) = TRY_CONVERT(datetime2(0), NULLIF(@MarkedBefore, N''), 126);
IF OBJECT_ID('sidata.$Table') IS NULL OR NOT $mark BEGIN SELECT CAST(-1 AS bigint); RETURN; END
IF @hi <= @lo BEGIN SELECT CAST(0 AS bigint); RETURN; END
DECLARE @ix int = (SELECT COUNT(*) FROM sys.indexes WHERE object_id = OBJECT_ID('sidata.$Table') AND index_id > 0 AND is_hypothetical = 0 AND is_disabled = 0);
DECLARE @cap int = 4000 / CASE WHEN @ix < 1 THEN 1 ELSE @ix END;
IF @cap < 1 SET @cap = 1;
SELECT @hi = MAX(x.k) FROM (SELECT TOP (@cap) $k AS k FROM sidata.$Table WHERE CollectionId = @c AND $k > @lo AND $k <= @hi ORDER BY $k) AS x;
IF @hi IS NULL BEGIN SELECT CAST(0 AS bigint); RETURN; END
BEGIN TRANSACTION;
IF OBJECT_ID('sidata.PublishedRun') IS NOT NULL
BEGIN
    DECLARE @lk int;
    EXEC @lk = sp_getapplock @Resource = N'sidata.PublishedRun', @LockMode = N'Shared', @LockOwner = N'Transaction', @LockTimeout = 10000;
    IF @lk < 0 BEGIN ROLLBACK TRANSACTION; SELECT CAST(-1 AS bigint); RETURN; END
    DECLARE @pub int = 0;
    EXEC sp_executesql N'SELECT @p = COUNT(*) FROM sidata.PublishedRun WHERE Name = N''current'' AND DetailedCollectionId = @c', N'@c int, @p int OUTPUT', @c = @c, @p = @pub OUTPUT;
    IF @pub > 0 BEGIN ROLLBACK TRANSACTION; SELECT CAST(-1 AS bigint); RETURN; END
    EXEC sp_executesql N'DELETE FROM sidata.$Table WHERE CollectionId = @c AND $k > @lo AND $k <= @hi
  AND $markQ
  AND NOT EXISTS (SELECT 1 FROM sidata.PublishedRun AS p WHERE p.Name = N''current'' AND p.DetailedCollectionId = @c);
SET @n = @@ROWCOUNT;', N'@c int, @lo bigint, @hi bigint, @mb datetime2(0), @n bigint OUTPUT', @c = @c, @lo = @lo, @hi = @hi, @mb = @mb, @n = @n OUTPUT;
END
ELSE
BEGIN
    DELETE FROM sidata.$Table WHERE CollectionId = @c AND $k > @lo AND $k <= @hi AND $mark;
    SET @n = @@ROWCOUNT;
END
COMMIT TRANSACTION;
SELECT @n;
"@
}

function Invoke-SIDataRetireRangesWide {
    <#
        Removes one marked Detailed collection's rows of -Table in WAVES of key ranges (Get-SIDataRetireBoundsSql, then each
        range Get-SIDataRetireSpanSql): a wave of more than one range runs at once, each on its own connection
        (Invoke-SIDataParallelRanges -- its watchdog says what a range waits on and cancels a range held up on a lock); a wave
        of one runs through -Invoke. Until nothing is left, the database refuses, -DeadlineUtc, or -ShouldStop answers why
        (asked before EVERY wave: a data sync or a data out that starts makes it stop between two waves).
        -Pace (a hashtable the caller keeps for the whole wake-up): Width (the ranges of the next wave), Target (the ranges the
        deadline asks for), Max (the database's cores), ConnectionInfo (the seam's; none = one range at a time), Log; this
        function sets HeldBack ($true once the database's load held the clean-up back) and WidthUsed (the most ranges of one
        wave). The housekeeping pacing before each wave: the database's load at the housekeeping HIGH mark -> it waits, the next
        ranges are smaller and the wave one range narrower; a load READ below the housekeeping LOW mark (Calm) -> one range
        wider again, up to Target (an unknown or middling load keeps the width). Never more
        ranges than the database's cores, never more rows in one statement than its cap.
        A failure of several ranges at once is said and the rest of the wake-up goes one range at a time from where the last
        whole wave ended (a range is idempotent). Returns the range driver's shape: @{ Rows; Done; Refused; Stopped; StopWhy }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][ValidateSet('Finding', 'Recommendation')][string]$Table,
          [Parameter(Mandatory)][string]$CollectionId, [ref]$BatchSize, [long]$TargetMs = 0, [datetime]$DeadlineUtc = [datetime]::MaxValue,
          $MarkedBeforeUtc = $null, [scriptblock]$ShouldStop, [Parameter(Mandatory)][hashtable]$Pace)
    if ($TargetMs -le 0) { $TargetMs = [long]$script:SIDataRetireAimMs }
    $bsql = Get-SIDataRetireBoundsSql -Table $Table
    $ssql = Get-SIDataRetireSpanSql -Table $Table
    $mbText = if ($null -ne $MarkedBeforeUtc) { Format-SIDataSqlTime -Time ([datetime]$MarkedBeforeUtc).ToUniversalTime() } else { '' }
    $size = [long]5000; if ($BatchSize -and $BatchSize.Value -gt 0) { $size = [long]$BatchSize.Value }
    $paced = [bool](Get-Command -Name Invoke-SISqlPacing -ErrorAction SilentlyContinue); $lastMs = 0L
    $log = $Pace['Log']
    foreach ($kn in 'Width', 'Target', 'Max') { if (-not $Pace.ContainsKey($kn) -or [int]$Pace[$kn] -lt 1) { $Pace[$kn] = 1 } }
    if (-not $Pace.ContainsKey('WidthUsed')) { $Pace['WidthUsed'] = 0 }
    # #1754 (3.1.110) -Pace.Share (< 1: the idle clean-up ahead of its aim, one range): after each wave a breath of the wave's
    # own time x (1 - share) / share (Get-SIDataHousekeepingBreath), never past -DeadlineUtc (the wake-up's budget, which ends
    # before its lease), asking -ShouldStop between its steps -- a run, a data sync or a data out that starts ends it at once.
    # The statements aim shorter too (aim x share, at least 1 s), so each burst is short against the load's 15-s readings.
    # -Pace.Sleep: the wait (the tests); none = Start-Sleep.
    $share = 1.0
    if ($Pace.ContainsKey('Share') -and $null -ne $Pace['Share']) { try { $share = [double]$Pace['Share'] } catch { $share = 1.0 } }
    if ($share -le 0 -or $share -gt 1) { $share = 1.0 }
    if ($share -lt 1) { $TargetMs = [long][Math]::Max(1000.0, [Math]::Round($TargetMs * $share)) }
    $nap = $Pace['Sleep']
    if (-not $Pace.ContainsKey('BreathMs')) { $Pace['BreathMs'] = 0L }
    $after = 0L; $total = 0L; $done = $false; $refused = $false; $stopWhy = ''
    $g = { param($r, [string]$n) $v = $null
           if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n] } }
           elseif ($r -is [System.Data.DataRow]) { $v = $r[$n] }
           elseif ($null -ne $r -and $r.PSObject.Properties[$n]) { $v = $r.$n }
           if ($v -is [System.DBNull]) { $null } else { $v } }
    while ($true) {
        # #1666 -Pace.CalmOnlyRead (the clean-up while a run goes): widen ONLY on a calm verdict from a load that was READ --
        # pacing off or a load that cannot be read never widens (the wave stays at one range)
        $needRead = [bool]$Pace['CalmOnlyRead']
        $shrink = $false; $st = ''; $calm = (-not $paced) -and -not $needRead
        if ($paced) {
            $pc = Invoke-SISqlPacing -Invoke $Invoke -LastBatchMs $lastMs -Housekeeping -DeadlineUtc $DeadlineUtc
            $st = [string]$pc.State
            $calm = (($st -eq 'off') -and -not $needRead) -or ($pc.PSObject.Properties['Calm'] -and [bool]$pc.Calm)
            if ($pc.Shrink) { $shrink = $true; $size = [Math]::Max(1L, [long][Math]::Floor($size / 2)); $Pace['Width'] = [Math]::Max(1, [int]$Pace['Width'] - 1); $Pace['HeldBack'] = $true }
            if ($pc.PSObject.Properties['Deadline'] -and $pc.Deadline) { break }
        }
        if ([datetime]::UtcNow -ge $DeadlineUtc) { break }
        # the data sync is always first: no new wave once it (or a data out) started -- asked right before the wave
        if ($ShouldStop) {
            $w = ''; try { $w = [string](& $ShouldStop) } catch { $w = ('whether a job started could not be read ({0})' -f $_.Exception.Message) }
            if ($w) { $stopWhy = $w; break }
        }
        # back up towards the width the deadline asks for, one range a wave, only while the database is calm: its load READ
        # and below the housekeeping low mark (support ticket 2026-11-10: an unknown or middling load never widens)
        if (-not $shrink -and $calm -and $st -ne 'waited' -and [int]$Pace['Width'] -lt [Math]::Min([int]$Pace['Target'], [int]$Pace['Max'])) { $Pace['Width'] = [int]$Pace['Width'] + 1 }
        $width = [int][Math]::Max(1, [Math]::Min([int]$Pace['Width'], [int]$Pace['Max']))
        $ci = $Pace['ConnectionInfo']
        if (-not $ci -or -not (Get-Command -Name Invoke-SIDataParallelRanges -ErrorAction SilentlyContinue)) { $width = 1 }
        $rows = @(@(& $Invoke $bsql @{ CollectionId = $CollectionId; After = $after; Batch = $size; Ranges = $width; MarkedBefore = $mbText } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { $done = $true; break }
        $rf = & $g $rows[0] 'Refused'
        if ($null -ne $rf -and [int]$rf -eq 1) { $refused = $true; break }
        $cap = & $g $rows[0] 'Cap'; $from = [long](& $g $rows[0] 'Lo')
        $wave = New-Object System.Collections.Generic.List[object]
        foreach ($r in $rows) { $hi = & $g $r 'Hi'; if ($null -ne $hi -and [long]$hi -gt $from) { $wave.Add(@($from, [long]$hi)); $from = [long]$hi } }
        if (-not $wave.Count) { $done = $true; break }
        if ($wave.Count -gt [int]$Pace['WidthUsed']) { $Pace['WidthUsed'] = $wave.Count }
        $sw = [Diagnostics.Stopwatch]::StartNew(); $n = 0L; $ms = 0L; $bad = $false
        if ($wave.Count -gt 1) {
            try {
                # a range held up on a lock is cancelled before the wake-up's end (half of what is left, at least the watch's
                # own minute), filled again once, then the wave fails and the rest goes one range at a time
                $leftS = if ($DeadlineUtc -eq [datetime]::MaxValue) { 900.0 } else { ($DeadlineUtc - [datetime]::UtcNow).TotalSeconds }
                # #1666 -Pace.StallSeconds (the clean-up while a run goes: 60): the watchdog cancels a range that makes no progress
                # (held up on a lock) after it. It does NOT bound a range that is working: a range's size follows its measured time
                # (aim SIDataRetireAimMs, 5 s) -- a wave normally ends in seconds, but one range can run longer when the database
                # slows. A data sync that starts during a wave waits for that wave to end (no new wave starts once it runs).
                $stallS = if ($Pace.ContainsKey('StallSeconds') -and [int]$Pace['StallSeconds'] -gt 0) { [int]$Pace['StallSeconds'] } else { [int][Math]::Max(60, $leftS / 2) }
                $res = Invoke-SIDataParallelRanges -ConnectionInfo $ci -Sql $ssql -CollectionId ([long]$CollectionId) -Ranges $wave.ToArray() -Params @{ MarkedBefore = $mbText } -Log $log -StallSeconds $stallS -What 'the clean-up of old data' -Watch 'clean-up watch'
                foreach ($x in @($res)) { if ($null -eq $x) { continue }; if ([long]$x.N -lt 0) { $bad = $true } else { $n += [long]$x.N }; if ([long]$x.Ms -gt $ms) { $ms = [long]$x.Ms } }
            } catch {
                if ($log) { & $log 'WARN' ('housekeeping: several key ranges at once did not work ({0}) -- this wake-up goes on one range at a time' -f $_.Exception.Message) }
                $Pace['Max'] = 1; $Pace['Width'] = 1; $Pace['Target'] = 1
                $lastMs = $sw.ElapsedMilliseconds
                continue
            }
        } else {
            $v = & $Invoke $ssql @{ CollectionId = $CollectionId; After = $wave[0][0]; Upto = $wave[0][1]; MarkedBefore = $mbText } 'scalar'
            $x = if ($null -eq $v -or $v -is [System.DBNull]) { 0L } else { [long]$v }
            if ($x -lt 0) { $bad = $true } else { $n = $x }
            $ms = $sw.ElapsedMilliseconds
        }
        $sw.Stop()
        $total += $n
        # review M3: a range the database refused is never counted as removed -- the collection is said as refused
        if ($bad) { $refused = $true; break }
        $lastMs = [Math]::Max(1L, $ms)
        $after = $from
        $size = Get-SIDataNextSize -Current $size -ElapsedMs $lastMs -TargetMs $TargetMs -Minimum 1
        if ($null -ne $cap -and [long]$cap -gt 0 -and $size -gt [long]$cap) { $size = [long]$cap }
        if ($share -lt 1) {
            $leftMs = if ($DeadlineUtc -eq [datetime]::MaxValue) { [double]::PositiveInfinity } else { ($DeadlineUtc - [datetime]::UtcNow).TotalMilliseconds }
            foreach ($bs in @(Get-SIDataHousekeepingBreath -WaveMs $lastMs -Share $share -LeftMs $leftMs)) {
                if ($nap) { & $nap ([long]$bs) } else { Start-Sleep -Milliseconds ([int]$bs) }
                $Pace['BreathMs'] = [long]$Pace['BreathMs'] + [long]$bs
                if ($ShouldStop) {
                    $w = ''; try { $w = [string](& $ShouldStop) } catch { $w = ('whether a job started could not be read ({0})' -f $_.Exception.Message) }
                    if ($w) { $stopWhy = $w; break }
                }
            }
            if ($stopWhy) { break }
        }
    }
    if ($BatchSize) { $BatchSize.Value = $size }
    [pscustomobject]@{ Rows = $total; Done = $done; Refused = $refused; Stopped = [bool]$stopWhy; StopWhy = $stopWhy }
}

function Remove-SIDataCollectionRows {
    <#
        THE ONE REMOVAL of a MARKED collection's rows (#1038 part 3: every caller that removes collection rows goes through
        here -- the housekeeping wake-up, and the retention step behind it). One plan item's grain and collection: its tables
        in the retire order ($script:SIDataRetireTables -- the finding rows LAST, so a removal that stops part way still shows
        as rows left), the two large tables in key ranges (Invoke-SIDataRetireRangeDelete), the others in batches below lock
        escalation (Invoke-SIDataBatchedDelete -Housekeeping -LockBound), all paced by the database's load. Today a row delete;
        the seam where a partition truncate takes its place (#1038 part 2) -- the callers do not change.
          -State: what is carried from one collection to the next (the batch size, each large table's range size, each batched
           table's lock bound); the caller keeps it. -DeadlineUtc: no new range / batch after it. -MarkedBeforeUtc: only a
           mark made before it (review B1; '' = any mark). -ShouldStop: asked before EVERY range and batch -- a non-empty answer
           (why) stops here; the collection stays marked with its rows left and the next wake-up goes on.
        Every statement removes rows only of a MARKED collection, never the published run's (the statements refuse it).
        Returns @{ Rows (per table: the rows removed); Done ($true = nothing left); Refused (the database refused);
        Stopped (not done, not refused: the deadline or -ShouldStop); Paused (-ShouldStop stopped it); StopWhy }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][ValidateSet('Detailed', 'Summary')][string]$Grain,
          [string]$CollectionId = '', [Parameter(Mandatory)][string]$CollectionTime, [hashtable]$State,
          [long]$BatchSize = 5000, [datetime]$DeadlineUtc = [datetime]::MaxValue, $MarkedBeforeUtc = $null, [scriptblock]$ShouldStop)
    if ($null -eq $State) { $State = @{} }
    if (-not $State.ContainsKey('Batch')) { $State['Batch'] = [long][Math]::Max(1L, $BatchSize) }
    if (-not $State.ContainsKey('Range')) { $State['Range'] = @{} }
    if (-not $State.ContainsKey('Bound')) { $State['Bound'] = @{} }
    $deadline = $DeadlineUtc; $lockBound = $State['Bound']; $markedBefore = $MarkedBeforeUtc
    $prm = @{ CollectionId = $CollectionId; CollectionTime = $CollectionTime; RunKey = ('{0}|{1}' -f $Grain, $CollectionTime) }
    $rows = [ordered]@{}; $done = $true; $refused = $false; $why = ''
    foreach ($t in $script:SIDataRetireTables[$Grain]) {
        if ([datetime]::UtcNow -ge $deadline) { $done = $false; break }
        if (-not $rows.Contains($t)) { $rows[$t] = 0L }
        if ($Grain -eq 'Detailed' -and $script:SIDataRetireRangeKeys.Contains($t) -and $CollectionId) {
            # #892 the large tables in key ranges; a range cut short leaves the collection unfinished
            $rb = if ($State['Range'].ContainsKey($t)) { [long]$State['Range'][$t] } else { [long][Math]::Max(1L, $BatchSize) }
            # 2026-11-10: a wake-up with nothing going hands its pace (State.Pace): several key ranges at once, as many as its
            # deadline asks and the database's load allows; without it one range at a time, as before
            $rr = if ($State.ContainsKey('Pace') -and $State['Pace'] -is [hashtable]) {
                Invoke-SIDataRetireRangesWide -Invoke $Invoke -Table $t -CollectionId $CollectionId -BatchSize ([ref]$rb) -DeadlineUtc $deadline -MarkedBeforeUtc $markedBefore -ShouldStop $ShouldStop -Pace $State['Pace']
            } else {
                Invoke-SIDataRetireRangeDelete -Invoke $Invoke -Table $t -CollectionId $CollectionId -BatchSize ([ref]$rb) -DeadlineUtc $deadline -MarkedBeforeUtc $markedBefore -ShouldStop $ShouldStop
            }
            $State['Range'][$t] = $rb
            $rows[$t] += [long]$rr.Rows
            # review M3: a range the database refused is never counted as removed
            if ($rr.Refused) { $refused = $true; $done = $false; break }
            if ($rr.PSObject.Properties['StopWhy'] -and $rr.StopWhy) { $why = [string]$rr.StopWhy; $done = $false; break }
            if (-not $rr.Done) { $done = $false; break }
            continue
        }
        $bp = $prm; $bsql = Get-SIDataRetireBatchSql -Grain $Grain -Table $t
        if ($null -ne $markedBefore -and $Grain -eq 'Detailed') { $bsql = Get-SIDataRetireBatchSql -Grain $Grain -Table $t -DataSyncMarkedBefore; $bp = @{} + $prm; $bp['MarkedBefore'] = (Format-SIDataSqlTime -Time ([datetime]$markedBefore).ToUniversalTime()) }
        # the batches stay below lock escalation (the key ranges' rule, worked out once per table) and wait for the
        # database to be calm (housekeeping)
        if (-not $lockBound.ContainsKey($t)) { $lockBound[$t] = Get-SIDataRetireBatchBound -Invoke $Invoke -Table $t }
        $hkStop = [ref]$false; $hkWhy = [ref]''
        $batch = [long]$State['Batch']
        $n = Invoke-SIDataBatchedDelete -Invoke $Invoke -Sql $bsql -Params $bp -BatchSize ([ref]$batch) -DeadlineUtc $deadline -Housekeeping -LockBound ([long]$lockBound[$t]) -Stopped $hkStop -ShouldStop $ShouldStop -StopWhy $hkWhy
        $State['Batch'] = $batch
        $rows[$t] += [long]$n
        # the wait reached the deadline, or a job started: this table may still hold rows -- the next tables (the finding rows
        # last) wait for the next call, so a collection with rows left always shows as one (HasRows)
        if ($hkWhy.Value) { $why = [string]$hkWhy.Value; $done = $false; break }
        if ($hkStop.Value) { $done = $false; break }
    }
    [pscustomobject]@{ Rows = $rows; Done = $done; Refused = $refused; Stopped = (-not $done -and -not $refused); Paused = [bool]$why; StopWhy = $why }
}

# ------------------------------------------------------------------------------------------------------------------
#  #1228 A COLLECTION'S OWN TRUST VERDICT GOES WITH ITS COLLECTION. sidata.CollectionTrust (one row per CollectionTime +
#  Grain, written by Risk Analysis) was never removed. The retention READS it (Get-SIDataRetentionStateSql /
#  Get-SIDataRetireTrustSql) and the data sync reads a collection's verdict by its time, so a verdict is removed only once
#  nothing can ask for it: its collection is marked AND every row of it is gone. Separate statements -- the retire range /
#  batch / mark statements are left as they are.
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataCollectionTrustRemoveSql {
    <#
        The verdict of ONE collection whose removal FINISHED (Invoke-SIDataCollectionRetention, at the point it says "its
        findings are removed"; after its other rows, so a removal that stopped part way keeps the verdict that explains the
        mark). The database itself refuses -- answers 0 -- unless the collection (@CollectionId for Detailed, @CollectionTime
        for Summary) is MARKED, has NO rows left (Detailed: findings and recommendations; Summary: its rows and assets), is
        not the published run's, and (Detailed) is not one a collection that is still kept carries rows from; and unless no
        OTHER collection of the same grain and time is still present (not marked, or marked with rows left). Answers the
        rows removed (0 or 1).
    #>
    param([Parameter(Mandatory)][ValidateSet('Detailed', 'Summary')][string]$Grain)
    if ($Grain -eq 'Summary') {
        return @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CollectionTrust') IS NULL OR OBJECT_ID('sidata.SummaryLoad') IS NULL OR COL_LENGTH('sidata.SummaryLoad', 'RetiredAt') IS NULL BEGIN SELECT 0; RETURN; END
DECLARE @t datetime2(3) = CONVERT(datetime2(3), @CollectionTime, 126);
DECLARE @ok int = 0;
EXEC sp_executesql N'SELECT @o = CASE WHEN EXISTS (SELECT 1 FROM sidata.SummaryLoad WHERE CollectionTime = @t AND RetiredAt IS NOT NULL)
                                       AND NOT EXISTS (SELECT 1 FROM sidata.SummaryLoad WHERE CollectionTime = @t AND RetiredAt IS NULL) THEN 1 ELSE 0 END', N'@t datetime2(3), @o int OUTPUT', @t = @t, @o = @ok OUTPUT;
IF @ok = 0 BEGIN SELECT 0; RETURN; END
IF OBJECT_ID('sidata.SummaryRow') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.SummaryRow WHERE CollectionTime = @t) BEGIN SELECT 0; RETURN; END
IF OBJECT_ID('sidata.SummaryAsset') IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.SummaryAsset WHERE CollectionTime = @t) BEGIN SELECT 0; RETURN; END
IF OBJECT_ID('sidata.PublishedRun') IS NOT NULL
BEGIN
    DECLARE @pub int = 0;
    EXEC sp_executesql N'SELECT @p = COUNT(*) FROM sidata.PublishedRun WHERE Name = N''current'' AND SummaryCollectionTime = @t', N'@t datetime2(3), @p int OUTPUT', @t = @t, @p = @pub OUTPUT;
    IF @pub > 0 BEGIN SELECT 0; RETURN; END
END
DELETE FROM sidata.CollectionTrust WHERE CollectionTime = @t AND Grain = N'Summary';
SELECT @@ROWCOUNT;
'@
    }
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CollectionTrust') IS NULL BEGIN SELECT 0; RETURN; END
DECLARE @c int = CONVERT(int, @CollectionId);
DECLARE @t datetime2(3) = NULL;
SELECT @t = CollectionTime FROM sidata.Collection WHERE CollectionId = @c AND Kind = N'Detailed' AND RetiredAt IS NOT NULL;
IF @t IS NULL BEGIN SELECT 0; RETURN; END
-- no row of it is left
IF EXISTS (SELECT 1 FROM sidata.Finding WHERE CollectionId = @c) OR EXISTS (SELECT 1 FROM sidata.Recommendation WHERE CollectionId = @c) BEGIN SELECT 0; RETURN; END
-- no other collection of the same time is still present (not marked, or marked with rows left)
IF EXISTS (SELECT 1 FROM sidata.Collection AS o WHERE o.Kind = N'Detailed' AND o.CollectionTime = @t AND o.CollectionId <> @c
                  AND (o.RetiredAt IS NULL OR EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = o.CollectionId))) BEGIN SELECT 0; RETURN; END
DECLARE @no int = 0;
-- never the published run's
IF OBJECT_ID('sidata.PublishedRun') IS NOT NULL
    EXEC sp_executesql N'SELECT @n = COUNT(*) FROM sidata.PublishedRun WHERE Name = N''current'' AND (DetailedCollectionId = @c OR DetailedCollectionTime = @t)', N'@c int, @t datetime2(3), @n int OUTPUT', @c = @c, @t = @t, @n = @no OUTPUT;
IF @no > 0 BEGIN SELECT 0; RETURN; END
-- never one a collection that is still kept carries rows from
IF OBJECT_ID('sidata.CollectionReportCarry') IS NOT NULL
    EXEC sp_executesql N'SELECT @n = COUNT(*) FROM sidata.CollectionReportCarry AS r JOIN sidata.Collection AS k ON k.CollectionId = r.CollectionId WHERE r.FromCollectionId = @c AND k.RetiredAt IS NULL', N'@c int, @n int OUTPUT', @c = @c, @n = @no OUTPUT;
IF @no > 0 BEGIN SELECT 0; RETURN; END
DELETE FROM sidata.CollectionTrust WHERE CollectionTime = @t AND Grain = N'Detailed';
SELECT @@ROWCOUNT;
'@
}

function Get-SIDataCollectionTrustOrphanSql {
    <#
        Verdicts whose collection is gone: of a grain, a verdict OLDER than the oldest collection of that grain that is still
        kept (not marked), with no collection of its time still present (not marked, or marked with rows left) -- a verdict
        left from before #1228, or of a collection a different clean-up removed. Never the published run's time, never a
        time a kept collection carries rows from; a grain with no kept collection is left alone (no bound). At most @Batch
        verdicts per grain per call, the oldest first. Answers the verdicts removed.
    #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('sidata.CollectionTrust') IS NULL OR COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL BEGIN SELECT 0; RETURN; END
DECLARE @b int = TRY_CONVERT(int, @Batch);
IF @b IS NULL OR @b < 1 SET @b = 1000;
DECLARE @pubD int = NULL; DECLARE @pubDT datetime2(3) = NULL; DECLARE @pubS datetime2(3) = NULL;
IF OBJECT_ID('sidata.PublishedRun') IS NOT NULL
    EXEC sp_executesql N'SELECT @d = DetailedCollectionId, @dt = DetailedCollectionTime, @s = SummaryCollectionTime FROM sidata.PublishedRun WHERE Name = N''current''',
         N'@d int OUTPUT, @dt datetime2(3) OUTPUT, @s datetime2(3) OUTPUT', @d = @pubD OUTPUT, @dt = @pubDT OUTPUT, @s = @pubS OUTPUT;
IF @pubDT IS NULL AND @pubD IS NOT NULL SELECT @pubDT = CollectionTime FROM sidata.Collection WHERE CollectionId = @pubD;
CREATE TABLE #gone (CollectionTime datetime2(3) NOT NULL, Grain nvarchar(16) NOT NULL, PRIMARY KEY (CollectionTime, Grain));
-- Detailed: older than the oldest kept collection, and no collection of its time still present
DECLARE @oldD datetime2(3) = (SELECT MIN(CollectionTime) FROM sidata.Collection WHERE Kind = N'Detailed' AND RetiredAt IS NULL);
IF @oldD IS NOT NULL
    INSERT #gone (CollectionTime, Grain)
    SELECT TOP (@b) t.CollectionTime, t.Grain FROM sidata.CollectionTrust AS t
    WHERE t.Grain = N'Detailed' AND t.CollectionTime < @oldD AND (@pubDT IS NULL OR t.CollectionTime <> @pubDT)
      AND NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.Kind = N'Detailed' AND c.CollectionTime = t.CollectionTime
                         AND (c.RetiredAt IS NULL OR c.CollectionId = @pubD
                              OR EXISTS (SELECT 1 FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId)
                              OR EXISTS (SELECT 1 FROM sidata.Recommendation AS r WHERE r.CollectionId = c.CollectionId)))
    ORDER BY t.CollectionTime;
-- ... and never a time a kept collection carries rows from
IF OBJECT_ID('sidata.CollectionReportCarry') IS NOT NULL
    EXEC sp_executesql N'DELETE g FROM #gone AS g WHERE g.Grain = N''Detailed'' AND EXISTS (SELECT 1 FROM sidata.Collection AS c
        JOIN sidata.CollectionReportCarry AS r ON r.FromCollectionId = c.CollectionId
        JOIN sidata.Collection AS k ON k.CollectionId = r.CollectionId AND k.RetiredAt IS NULL
        WHERE c.Kind = N''Detailed'' AND c.CollectionTime = g.CollectionTime)';
-- Summary: the same rule over its loads -- a marked load still counts as present while it has rows OR assets left (as the
-- per-collection removal checks); a database without sidata.SummaryAsset is not swept at all
IF OBJECT_ID('sidata.SummaryLoad') IS NOT NULL AND COL_LENGTH('sidata.SummaryLoad', 'RetiredAt') IS NOT NULL AND OBJECT_ID('sidata.SummaryRow') IS NOT NULL AND OBJECT_ID('sidata.SummaryAsset') IS NOT NULL
    EXEC sp_executesql N'DECLARE @oldS datetime2(3) = (SELECT MIN(CollectionTime) FROM sidata.SummaryLoad WHERE RetiredAt IS NULL);
IF @oldS IS NOT NULL
    INSERT #gone (CollectionTime, Grain)
    SELECT TOP (@b) t.CollectionTime, t.Grain FROM sidata.CollectionTrust AS t
    WHERE t.Grain = N''Summary'' AND t.CollectionTime < @oldS AND (@p IS NULL OR t.CollectionTime <> @p)
      AND NOT EXISTS (SELECT 1 FROM sidata.SummaryLoad AS l WHERE l.CollectionTime = t.CollectionTime
                         AND (l.RetiredAt IS NULL OR EXISTS (SELECT 1 FROM sidata.SummaryRow AS s WHERE s.CollectionTime = l.CollectionTime)
                              OR EXISTS (SELECT 1 FROM sidata.SummaryAsset AS a WHERE a.CollectionTime = l.CollectionTime)))
    ORDER BY t.CollectionTime;', N'@b int, @p datetime2(3)', @b = @b, @p = @pubS;
DELETE t FROM sidata.CollectionTrust AS t JOIN #gone AS g ON g.CollectionTime = t.CollectionTime AND g.Grain = t.Grain;
DECLARE @n int = @@ROWCOUNT;
DROP TABLE #gone;
SELECT @n;
'@
}

function ConvertTo-SIDataCount {
    <# PURE. A scalar answer as a count: the first number in it, else 0 (never throws). #>
    param($Value)
    foreach ($v in @($Value)) {
        if ($null -eq $v -or $v -is [System.DBNull]) { continue }
        $n = 0L
        if (($v -is [ValueType] -or $v -is [string]) -and [long]::TryParse([string]$v, [ref]$n)) { return $n }
    }
    0L
}

function Format-SIDataRetentionText {
    <# PURE. The one plain line: what was kept, what was removed and how many rows per table. -Result: Invoke-SIDataCollectionRetention's (before its Text). #>
    param([Parameter(Mandatory)]$Result, [switch]$DryRun)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $label = @{ Detailed = 'Risk Analysis'; Summary = 'Risk Analysis Summary' }
    $kept = foreach ($gr in 'Detailed', 'Summary') {
        $k = @(@($Result.Plan) | Where-Object { $_ -and $_.Grain -eq $gr -and $_.Action -eq 'Keep' -and $_.Status -eq 'Complete' } | Sort-Object CollectionTime -Descending)
        if ($k.Count) { '{0} {1}' -f $label[$gr], ((@($k | ForEach-Object { [string]::Format($inv, '{0:yyyy-MM-dd HH:mm}', $_.CollectionTime) })) -join ' + ') }
    }
    $keptText = if (@($kept).Count) { 'kept ' + (@($kept) -join '; ') + ' (UTC)' } else { 'no complete collection yet' }
    $acted = @(@($Result.Plan) | Where-Object { $_ -and $_.Action -in 'Retire', 'Finish' })
    if ($DryRun) {
        return ('{0}; would remove the rows of {1} older or abandoned collection(s) -- nothing is written in a dry run' -f $keptText, $acted.Count)
    }
    $done = @($Result.Removed)
    $refusedText = ''
    if (@($Result.Refused).Count) { $refusedText = (' {0} collection(s) were not removed: the database did not confirm newer complete collections.' -f @($Result.Refused).Count) }
    # #816: a removal cut short by its time budget -- the collection is marked (never shown again) and the next call finishes it
    $stopped = $Result.PSObject.Properties['Stopped'] -and $Result.Stopped
    # #1038 part 3: a job started -- the removal gives way between two ranges
    $paused = if ($Result.PSObject.Properties['Paused'] -and $Result.Paused) { [string]$Result.Paused } else { '' }
    if ($paused) { $refusedText += [string]::Format($inv, ' Paused part way ({0:N0} finding row(s) removed so far): {1} -- the rest is removed when nothing runs.', [long]$Result.Rows['findings'], $paused) }
    elseif ($stopped) { $refusedText += [string]::Format($inv, ' The time budget of this step ended part way ({0:N0} finding row(s) removed so far) -- the rest is removed next time.', [long]$Result.Rows['findings']) }
    if (-not $done.Count) { return ('{0}; {1}{2}' -f $keptText, $(if ($stopped) { 'removal in progress.' } else { 'nothing older to remove.' }), $refusedText) }
    $ab = @($done | Where-Object { $_.Why -in 'abandoned', 'stopped run' }).Count
    $r = $Result.Rows
    $text = [string]::Format($inv, '{0}; removed the rows of {1} collection(s) ({2} abandoned by a run that stopped, {3} older) -- findings {4:N0}, recommendations {5:N0}, prepared issue rows {6:N0}, staged rows {7:N0}, Summary rows {8:N0}, Summary assets {9:N0}. Their day totals stay for the trends.',
        $keptText, $done.Count, $ab, ($done.Count - $ab), $r['findings'], $r['recommendations'], $r['issueRows'], ($r['stagedRows'] + $r['defenderKeys']), $r['summaryRows'], $r['summaryAssets'])
    $text + $refusedText
}

function Invoke-SIDataCollectionRetention {
    <#
        THE STEP (see above): reads every collection, plans, marks and removes in batches; a dry run plans only. NEVER
        throws -- a failure is Status 'failed' with its Error, and the next run tries again (a marked collection with rows
        left is finished then). Returns @{ Status (ok | nothing | dry-run | failed); Plan; Removed (the plan items done);
        Refused; Rows (per table); Text (the one log line); Error }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log,
          # the FIRST batch's size; every next one follows the last one's measured time (Invoke-SIDataBatchedDelete)
          [long]$BatchSize = 5000,
          # #746: a stopped run's collection older than this many days, with a newer run of its grain after it, is abandoned
          [int]$StaleDays = 7, [datetime]$NowUtc = [datetime]::UtcNow,
          # #816: given ONLY when no pipeline run is running -- a Detailed collection still loading after this many hours is a
          # stopped run's (Get-SIDataCollectionRetentionPlan -IdleStaleHours); 0 = that rule off
          [double]$IdleStaleHours = 0,
          # #816: the step's own time budget (the pipeline runner's wake-up): no new batch after it; the next call finishes
          # what was marked (Finish). 0 = no budget (the data sync)
          [int]$TimeBudgetSeconds = 0,
          # #834: MARK only -- the collections the plan retires are marked (RetiredAt: never derived, prepared or shown again,
          # the views and their own index ranges skip them at once) and NO row is removed. The data sync marks right after its
          # loads (so it never derives a collection it removes in the same run), and -- when the pipeline started it -- leaves
          # the rows to the pipeline runner's wake-ups, which remove them while no run is running (Invoke-SIDataStoppedRunCleanup:
          # 'Finish' for a marked collection with rows left), never on a database the sync itself has saturated.
          [switch]$MarkOnly,
          # with -MarkOnly: the plain words of who removes the rows (said in the line)
          [string]$RowsRemovedBy = '',
          # #882: the owner floor (Get-SIDataLoadingOwnerFloor) in place of -IdleStaleHours, with its plain reason; and
          # -OnlyWhy: act only on the plan's items of these kinds (e.g. 'stopped run' while a pipeline run is going)
          $IdleBeforeUtc = $null, [string]$IdleReason = '', [string[]]$OnlyWhy = @(),
          # #892 -FinishOnly: ONLY the collections that are marked already and still hold rows are removed (Finish); nothing
          # is newly marked, nothing else in the plan is acted on. The pipeline runner's wake-up while a run is going.
          # -FinishFloorUtc (required with -FinishOnly: the owner floor, Get-SIDataLoadingOwnerFloor): a marked collection
          # that is NOT complete and started at or after it is left alone -- a live run may own it. Never the published one
          # (the plan keeps it, and every range statement refuses it).
          # -FinishMarkedBeforeUtc (required with -FinishOnly, review B1: the start of the running pipeline run): ONLY marks the data
          # sync made (RetiredWhy superseded / abandoned) and the 'stopped run' marks (#882) made BEFORE it -- nothing in this run
          # can be writing those. A 'stopped run' mark made while THIS run goes can hit a collection the data sync is still
          # loading: its rows wait for the next run or a wake-up with no run going. The database checks the same on every
          # statement. FAIL SAFE: none given = nothing removed;
          # no time budget = nothing removed (review M5).
          [switch]$FinishOnly, $FinishFloorUtc = $null, $FinishMarkedBeforeUtc = $null,
          # #1038 part 3 -ShouldStop: asked before EVERY range and batch of the removal (Remove-SIDataCollectionRows); a
          # non-empty answer (why: a pipeline run, a data sync or a data out started) stops the removal there -- Stopped, and
          # Paused carries the why. The collection stays marked with its rows left; the next wake-up goes on.
          [scriptblock]$ShouldStop,
          # 2026-11-10 -Pace (the wake-up with nothing going, Invoke-SIDataStoppedRunCleanup): the large tables go in several key
          # ranges at once (Invoke-SIDataRetireRangesWide); the hashtable is kept by the caller and tells it how wide it went
          [hashtable]$Pace,
          # #1218: how many complete collections per grain are kept (Resolve-SIDataKeepCollections: SI_Data_KeepCollections,
          # fewer while the database is 70 % full or more); at least 2. Not given = 2, the old rule -- every product caller passes it
          [int]$KeepCollections = 2)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $staleText = if ($StaleDays -gt 0) { Format-SIDataSqlTime -Time ($NowUtc.ToUniversalTime().AddDays(-$StaleDays)) } else { '' }
    $idleText = if ($null -ne $IdleBeforeUtc) { Format-SIDataSqlTime -Time (([datetime]$IdleBeforeUtc).ToUniversalTime()) } elseif ($IdleStaleHours -gt 0) { Format-SIDataSqlTime -Time ($NowUtc.ToUniversalTime().AddHours(-$IdleStaleHours)) } else { '' }
    $deadline = if ($TimeBudgetSeconds -gt 0) { [datetime]::UtcNow.AddSeconds($TimeBudgetSeconds) } else { [datetime]::MaxValue }
    $out = [ordered]@{ Status = 'ok'; Plan = @(); Removed = @(); Refused = @(); Stopped = $false; Paused = ''; Text = ''; Error = ''; TrustRemoved = 0L; TrustOrphansRemoved = 0L
                       Rows = [ordered]@{ findings = 0L; recommendations = 0L; issueRows = 0L; stagedRows = 0L; defenderKeys = 0L; summaryRows = 0L; summaryAssets = 0L } }
    $key = @{ Finding = 'findings'; Recommendation = 'recommendations'; IssueContext = 'issueRows'; RaStage = 'stagedRows'; RaDefenderKey = 'defenderKeys'; SummaryRow = 'summaryRows'; SummaryAsset = 'summaryAssets' }
    try {
        # the pacing of the batched deletes says its line through this step's log
        if (Get-Command -Name Get-SISqlPacer -ErrorAction SilentlyContinue) { $null = Get-SISqlPacer -Invoke $Invoke -Log $Log }
        $state = @(@(& $Invoke (Get-SIDataRetentionStateSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if (-not $state.Count) {
            $out.Status = 'nothing'
            $out.Text = 'no collection is stored yet (or the database does not have the retention mark yet -- the updater adds it) -- nothing removed'
            & $Log 'INFO' ('collections : ' + $out.Text)
            return [pscustomobject]$out
        }
        $links = @(@(& $Invoke (Get-SIDataRetentionCarrySql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        # the plan answers as ONE array (', $out.ToArray()'): assigned first, then enumerated -- @(...) around the call would
        # make it a list holding that array as its one item
        $planRaw = Get-SIDataCollectionRetentionPlan -Collections $state -CarryLinks $links -NowUtc $NowUtc -StaleDays $StaleDays -IdleStaleHours $IdleStaleHours -IdleBeforeUtc $IdleBeforeUtc -IdleReason $IdleReason -KeepCollections $KeepCollections
        $plan = @(foreach ($x in @($planRaw)) { if ($null -ne $x) { $x } })
        # #882: only the kinds asked for are acted on (the rest of the plan is kept as it is, and said as kept)
        if (@($OnlyWhy).Count) { $plan = @(foreach ($x in $plan) { if ($x.Action -in 'Retire', 'Finish' -and @($OnlyWhy) -notcontains [string]$x.Why) { $x.Action = 'Keep'; $x.Reason = 'left to the data sync and to a wake-up with no run running' }; $x }) }
        # #892: only what is marked already; FAIL SAFE -- no floor, no run start or no budget = nothing is removed
        $markedBefore = $null
        if ($FinishOnly) {
            $floor = if ($null -ne $FinishFloorUtc) { ([datetime]$FinishFloorUtc).ToUniversalTime() } else { $null }
            $markedBefore = if ($null -ne $FinishMarkedBeforeUtc) { ([datetime]$FinishMarkedBeforeUtc).ToUniversalTime() } else { $null }
            $plan = @(foreach ($x in $plan) {
                if ($x.Action -eq 'Retire') { $x.Action = 'Keep'; $x.Reason = 'not marked by this step -- only collections marked already are removed while a run is going' }
                elseif ($x.Action -eq 'Finish' -and $TimeBudgetSeconds -le 0) { $x.Action = 'Keep'; $x.Reason = 'no time budget was given -- nothing is removed while a run is going' }
                elseif ($x.Action -eq 'Finish' -and $null -eq $floor) { $x.Action = 'Keep'; $x.Reason = 'which collection the live run owns is not known -- nothing is removed' }
                elseif ($x.Action -eq 'Finish' -and $null -eq $markedBefore) { $x.Action = 'Keep'; $x.Reason = 'when the running pipeline run started is not known -- nothing is removed' }
                # 2026-10-23 (installs at 45-61 % of the database maximum, 4-7 'Loading' collections no live run owns, some with
                # 1.4-1.8 M rows: a run is nearly always going there, so a wake-up with no run going never came): a 'stopped run'
                # mark (#882) made BEFORE the running pipeline run started goes the same way as the data sync's marks -- the
                # run that could have been loading it is over, and a marked collection is never derived or shown again. A mark
                # made during this run still waits (the rule below), and the owner floor still applies.
                elseif ($x.Action -eq 'Finish' -and [string]$x.RetiredWhy -notin 'superseded', 'abandoned', 'stopped run', 'untrusted') { $x.Action = 'Keep'; $x.Reason = 'marked for another reason -- its rows are removed by a wake-up with no run going' }
                elseif ($x.Action -eq 'Finish' -and ($null -eq $x.RetiredAt -or $x.RetiredAt -ge $markedBefore)) { $x.Action = 'Keep'; $x.Reason = 'marked after the running pipeline run started -- its rows are removed once that run is over' }
                elseif ($x.Action -eq 'Finish' -and $x.Status -ne 'Complete' -and $x.CollectionTime -ge $floor) { $x.Action = 'Keep'; $x.Reason = 'still loading and started after the Risk Analysis going now -- a live run may own it' }
                $x })
        }
        $out.Plan = $plan
        if ($DryRun) {
            $out.Status = 'dry-run'
            $out.Text = Format-SIDataRetentionText -Result ([pscustomobject]$out) -DryRun
            & $Log 'INFO' ('collections : ' + $out.Text)
            return [pscustomobject]$out
        }
        # what the removal carries from one collection to the next: the batch size, each large table's range size (#892,
        # each starts at -BatchSize) and each batched table's lock-escalation bound (Get-SIDataRetireBatchBound)
        $rmState = @{ Batch = [long][Math]::Max(1L, $BatchSize); Range = @{}; Bound = @{} }
        if ($Pace) { $rmState['Pace'] = $Pace }
        $marked = New-Object System.Collections.Generic.List[object]
        $stuck = New-Object System.Collections.Generic.List[string]
        foreach ($p in @($plan | Where-Object { $_.Action -in 'Retire', 'Finish' } | Sort-Object CollectionTime)) {
          try {
            # #834 -MarkOnly: a collection marked already (Finish) is left as it is; a new one is only marked
            if ($MarkOnly -and $p.Action -ne 'Retire') { $marked.Add($p); continue }
            if ([datetime]::UtcNow -ge $deadline) { $out.Stopped = $true; break }
            $tText = Format-SIDataSqlTime -Time $p.CollectionTime
            $prm = @{ CollectionId = $(if ($null -ne $p.CollectionId) { [string]$p.CollectionId } else { '' }); CollectionTime = $tText; RunKey = ('{0}|{1}' -f $p.Grain, $tText) }
            if ($p.Action -eq 'Retire') {
                # #816: the idle rule's collection is accepted by the database only through its own guarded case
                $isIdle = ($p.Why -eq 'stopped run' -and $p.Grain -eq 'Detailed' -and $idleText)
                $mp = @{ CollectionId = $prm.CollectionId; CollectionTime = $tText; Why = [string]$p.Why; StaleBefore = $staleText }
                if ($isIdle) { $mp['IdleBefore'] = $idleText }
                $m = [int](& $Invoke (Get-SIDataRetireMarkSql -Grain $p.Grain -Idle:([bool]$isIdle)) $mp 'scalar')
                if ($m -ne 1) { $out.Refused += $p; continue }
                # framework IMAGE-PRUNE / TRUST point 5 (Invardia 2026-11-12): THE DECISION IS SAID PER COLLECTION, recorded (the
                # mark) BEFORE any of its rows is removed. Never fails the step.
                try { & $Log 'INFO' ('collections : collection {0} ({1}, {2}) marked removed{3} -- {4}' -f $prm.CollectionId, $p.Grain, $tText, $(if ([string]$p.Why -eq 'untrusted') { ' as untrusted' } else { '' }), $(if ("$($p.Reason)".Trim()) { "$($p.Reason)".Trim() } else { [string]$p.Why })) } catch { }
                if ($MarkOnly) { $marked.Add($p); continue }
            }
            # #1038 part 3: THE ONE REMOVAL (Remove-SIDataCollectionRows) -- the seam a partition truncate takes over (part 2)
            $rm = Remove-SIDataCollectionRows -Invoke $Invoke -Grain $p.Grain -CollectionId $prm.CollectionId -CollectionTime $tText -State $rmState -BatchSize $BatchSize -DeadlineUtc $deadline -MarkedBeforeUtc $markedBefore -ShouldStop $ShouldStop
            foreach ($t in @($rm.Rows.Keys)) { $out.Rows[$key[$t]] += [long]$rm.Rows[$t] }
            # review M3: the database refused this collection's rows (not marked as asked, or the published run) -- said as refused,
            # never as removed; the next collection is looked at
            if ($rm.Refused) { $out.Refused += $p; continue }
            # a run, a data sync or a data out started: the removal stops between two ranges; the collection stays marked with
            # its rows left and the next wake-up with nothing running goes on (Finish)
            if ($rm.Paused) { $out.Stopped = $true; $out.Paused = [string]$rm.StopWhy; break }
            # a removal its time budget cut short is marked (RetiredAt) and finished by the next call (Finish) -- never shown again
            if (-not $rm.Done -or [datetime]::UtcNow -ge $deadline) { $out.Stopped = $true; break }
            $out.Removed += $p
            # #1228: its rows are all gone -- its own trust verdict goes too, in the same step and AFTER its rows (a removal that
            # stopped part way never reaches here, so the verdict that explains the mark stays). The database refuses unless
            # the collection is marked, holds no row, is not the published one and is not carried from. Never fails the step.
            $trustGone = 0L
            try {
                $tp = @{ CollectionId = $prm.CollectionId; CollectionTime = $tText }
                $trustGone = ConvertTo-SIDataCount (& $Invoke (Get-SIDataCollectionTrustRemoveSql -Grain $p.Grain) $tp 'scalar')
            } catch { $trustGone = 0L }
            $out.TrustRemoved += $trustGone
            # ... and its result as it goes (the trend totals stay)
            try { & $Log 'INFO' ('collections : collection {0} ({1}, {2}): its findings are removed ({3} row(s)){4}; its totals for the trends stay' -f $prm.CollectionId, $p.Grain, $tText, (@($rm.Rows.Values) | Measure-Object -Sum).Sum, $(if ($trustGone -gt 0) { ', with its saved verdict on the source data' } else { '' })) } catch { }
          } catch {
            # one that can't be removed never holds up the others: it is named, and the next run tries it again
            $stuck.Add(('collection {0} ({1}, {2}): {3}' -f $p.CollectionId, $p.Grain, (Format-SIDataSqlTime -Time $p.CollectionTime), $_.Exception.Message))
          }
        }
        # #1228: verdicts whose collection is gone (left from before this clean-up removed them, or of a collection another
        # clean-up removed) -- older than the oldest kept collection of their grain, a bounded number per call. Only by the
        # full step (not a mark-only, finish-only or dry run), and only when this step was not stopped. Said in one line.
        if (-not $MarkOnly -and -not $FinishOnly -and -not $out.Stopped -and [datetime]::UtcNow -lt $deadline) {
            $orphans = 0L
            try { $orphans = ConvertTo-SIDataCount (& $Invoke (Get-SIDataCollectionTrustOrphanSql) @{ Batch = [string][Math]::Max(1L, $BatchSize) } 'scalar') } catch { $orphans = 0L }
            $out.TrustOrphansRemoved = $orphans
            if ($orphans -gt 0) { try { & $Log 'INFO' ('collections : removed {0} saved verdict(s) on the source data of collections that are no longer stored' -f $orphans) } catch { } }
        }
        $out['Marked'] = $marked.ToArray()
        if ($MarkOnly) {
            $inv = [Globalization.CultureInfo]::InvariantCulture
            $by = if ($RowsRemovedBy) { $RowsRemovedBy } else { 'by the end of this data sync' }
            $newly = @($marked | Where-Object { $_.Action -eq 'Retire' }).Count
            $out.Text = if ($marked.Count -eq 0) { 'nothing older to remove' }
                        else { [string]::Format($inv, '{0} older or abandoned collection(s) are marked removed{1} -- never shown again; their rows are removed {2}', $marked.Count, $(if ($newly -lt $marked.Count) { [string]::Format($inv, ' ({0} newly)', $newly) } else { '' }), $by) }
            if (@($out.Refused).Count) { $out.Text += [string]::Format($inv, '; {0} collection(s) were not marked: the database did not confirm newer complete collections', @($out.Refused).Count) }
            if ($stuck.Count) { $out.Status = 'failed'; $out.Error = ($stuck -join '; '); $out.Text += [string]::Format($inv, '; {0} collection(s) could not be marked and stay as they are ({1}) -- the next run tries again', $stuck.Count, $out.Error) }
            & $Log $(if ($stuck.Count) { 'WARN' } else { 'INFO' }) ('collections : ' + $out.Text)
            return [pscustomobject]$out
        }
        $out.Text = Format-SIDataRetentionText -Result ([pscustomobject]$out)
        if ($stuck.Count) {
            $out.Status = 'failed'; $out.Error = ($stuck -join '; ')
            $out.Text += [string]::Format([Globalization.CultureInfo]::InvariantCulture, ' {0} collection(s) could not be removed this run ({1}) -- nothing current is affected; the next run tries again.', $stuck.Count, $out.Error)
        }
        & $Log $(if ($stuck.Count) { 'WARN' } elseif (@($out.Removed).Count) { 'OK' } else { 'INFO' }) ('collections : ' + $out.Text)
    } catch {
        $out.Status = 'failed'; $out.Error = $_.Exception.Message
        $out.Text = ('the older collections were not removed this run ({0}) -- nothing current is affected; the next run tries again' -f $_.Exception.Message)
        & $Log 'WARN' ('collections : ' + $out.Text)
    }
    [pscustomobject]$out
}

# ------------------------------------------------------------------------------------------------------------------
#  STOPPED RUNS (#816, owner 2026-10-20: "put #816 cleanup in the next release too"). A run that failed or was cancelled
#  leaves its Detailed collection 'Loading' with its rows (at a large install ~1 M per attempt; 80 % of one install's
#  sidata.Finding). The collections' retention above removes them, but only at the END of a SUCCESSFUL data sync -- which
#  an install whose runs keep failing never reaches. So the pipeline runner calls this on its wake-up, ONLY while no
#  pipeline run is running: the same plan, marks and batched deletes (Invoke-SIDataCollectionRetention), plus the idle rule
#  (a collection still loading after -IdleStaleHours with no run running is a stopped run's), inside a time budget. The
#  published run's collection, a complete one the views read and a result waiting for the data sync are never touched.
#  Afterwards it records how many collections are still loading and their rows (cfg.InstallState 'StoppedRuns').
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataRunByPipelineSql {
    <# The settings database: how many of this job's steps run in a running pipeline run (0 = not started by the pipeline). #>
    "IF OBJECT_ID(N'cfg.FlowStepRun') IS NULL OR OBJECT_ID(N'cfg.FlowRun') IS NULL SELECT CAST(0 AS int) ELSE SELECT COUNT(*) FROM cfg.FlowStepRun AS s JOIN cfg.FlowRun AS r ON r.FlowRunId = s.FlowRunId WHERE s.Job = @Job AND s.State IN (N'Starting', N'Running') AND r.State = N'Running';"
}

function Test-SIDataRunByPipeline {
    <#
        #834 Did the pipeline start this data sync? Then the pipeline runner's wake-ups remove the rows of the collections it
        marks, once the run has ended (Invoke-SIDataStoppedRunCleanup). Not shown -- no seam, no record, a database that
        cannot be read -- is $false. #1037: either way the data sync only marks (its data out never waits on a removal);
        the answer now only words its log line. Never throws.
    #>
    param([scriptblock]$Invoke, [string]$Job = 'asset-datasync')
    if (-not $Invoke) { return $false }
    try { return ([int](& $Invoke (Get-SIDataRunByPipelineSql) @{ Job = $Job } 'scalar') -gt 0) } catch { return $false }
}

function Get-SIDataLoadingStateSql {
    <# The Detailed collections still 'Loading' (not retired) and -- -WithRows -- their finding rows (counted on the clustered
       key per collection; else Rows = -1, not counted): one row (N, Rows). 0 / 0 on a database without the tables or the mark. #>
    param([switch]$WithRows)
    $rows = if ($WithRows) { '(SELECT COUNT_BIG(*) FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId)' } else { 'CAST(0 AS bigint)' }
    $sum = if ($WithRows) { 'ISNULL(SUM(x.R), 0)' } else { 'CAST(-1 AS bigint)' }
    @"
SET NOCOUNT ON;
IF OBJECT_ID('sidata.Collection') IS NULL OR OBJECT_ID('sidata.Finding') IS NULL OR COL_LENGTH('sidata.Collection', 'RetiredAt') IS NULL
BEGIN SELECT CAST(0 AS int) AS N, CAST(0 AS bigint) AS [Rows]; RETURN; END
SELECT COUNT(*) AS N, $sum AS [Rows]
FROM (SELECT c.CollectionId, $rows AS R
      FROM sidata.Collection AS c WHERE c.Kind = N'Detailed' AND c.Status <> N'Complete' AND c.RetiredAt IS NULL) AS x;
"@
}

function Get-SIDataStoppedRunsRecordSql {
    <# The ONE statement that records the state in cfg.InstallState 'StoppedRuns' (settings database; the engine role holds
       SELECT / INSERT / UPDATE there). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'StoppedRuns')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'StoppedRuns';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'StoppedRuns', @Value, NULL, @By);
END
'@
}

function Get-SIDataStoppedRunsValue {
    <# PURE. The recorded value: compact JSON under 400 characters -- { loading, loadingRows, removed, removedRows, stopped, at }. #>
    param([int]$Loading = 0, [long]$LoadingRows = 0, [int]$Removed = 0, [long]$RemovedRows = 0, [bool]$Stopped = $false, [datetime]$AtUtc = [datetime]::UtcNow)
    ([ordered]@{ loading = $Loading; loadingRows = $LoadingRows; removed = $Removed; removedRows = $RemovedRows; stopped = $Stopped
                 at = $AtUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } | ConvertTo-Json -Compress)
}

function Get-SIDataRaStepOwnerSql {
    <# #882 The settings database: the Risk Analysis Detailed steps of RUNNING pipeline runs that are still open -- how many
       (Open) and when the oldest started (Since; NULL when none, or when an open one has no start recorded: Unknown = 1). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.FlowStepRun') IS NULL OR OBJECT_ID(N'cfg.FlowRun') IS NULL
BEGIN SELECT CAST(-1 AS int) AS [Open], CAST(NULL AS datetime2(3)) AS Since, CAST(1 AS int) AS Unknown; RETURN; END
SELECT COUNT(*) AS [Open], MIN(s.StartedUtc) AS Since, CASE WHEN SUM(CASE WHEN s.StartedUtc IS NULL THEN 1 ELSE 0 END) > 0 THEN 1 ELSE 0 END AS Unknown
FROM cfg.FlowStepRun AS s JOIN cfg.FlowRun AS r ON r.FlowRunId = s.FlowRunId
WHERE s.Job = @Job AND s.State IN (N'Starting', N'Running') AND r.State = N'Running';
'@
}

function Get-SIDataLoadingOwnerFloor {
    <#
        PURE. #882 -- WHICH 'Loading' COLLECTION DOES A LIVE RUN STILL OWN? (largest tenant 2026-10-21: collections 20, 21, 23
        and 24 stayed 'Loading' after broken runs; at that install a pipeline run is nearly always going, so #816's cleanup --
        which waits for NO run to be running -- never reached them.) The Risk Analysis Detailed producer begins its collection
        when it starts, so the only collection a live run can still be writing is one that started at or after the oldest
        Risk Analysis work that is going now: an open Detailed step of a running pipeline run (-OpenSteps / -StepSince /
        -StepUnknown) or a running execution of its job (-ProbeKnown / -ProbeSince: the job's executions, also one started by
        hand). Returns @{ Before; Why }: Before = that start minus 5 minutes (the clocks' slack) -- or, when nothing of Risk
        Analysis is going at all, -NowUtc minus 5 minutes; every not-complete collection that started BEFORE it, not pending,
        not published, belongs to no live run. Before = $null (Why says why) when it cannot be shown: an open step without a
        start, or no open step and the executions could not be read. FAIL SAFE: unknown = nothing is touched.
    #>
    param([int]$OpenSteps = 0, $StepSince = $null, [bool]$StepUnknown = $false, [bool]$ProbeKnown = $false, $ProbeSince = $null,
          [datetime]$NowUtc = [datetime]::UtcNow)
    $o = { param($b, $w) [pscustomobject]@{ Before = $b; Why = [string]$w } }
    if ($OpenSteps -lt 0) { return (& $o $null 'the run records could not be read') }
    if ($OpenSteps -gt 0 -and ($StepUnknown -or $null -eq $StepSince)) { return (& $o $null 'an open Risk Analysis step has no start recorded') }
    # the job's executions are always needed: a step can FOLLOW an execution that started before it (a job that was
    # already running), whose collection then started before the step did
    if (-not $ProbeKnown) { return (& $o $null 'whether Risk Analysis runs right now could not be read') }
    $c = New-Object System.Collections.Generic.List[datetime]
    if ($OpenSteps -gt 0) { $c.Add(([datetime]$StepSince).ToUniversalTime()) }
    if ($null -ne $ProbeSince) { $c.Add(([datetime]$ProbeSince).ToUniversalTime()) }
    if (-not $c.Count) { return (& $o $NowUtc.ToUniversalTime().AddMinutes(-5) 'no Risk Analysis runs now') }
    $min = ($c | Sort-Object | Select-Object -First 1)
    & $o $min.AddMinutes(-5) ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'the Risk Analysis going now started {0:yyyy-MM-dd HH:mm} UTC', $min))
}

# ------------------------------------------------------------------------------------------------------------------
#  THE CLEAN-UP AS HOUSEKEEPING (#1038 part 3, owner 2026-11-01: "servicenow is most critical" / "cleanup is low prio").
#  No job removes collection rows in its own path any more: a sync only MARKS. ONE path removes the marked rows -- the
#  pipeline runner's wake-up (Invoke-SIDataStoppedRunCleanup) -- and only while NOTHING that reads or loads the data is
#  going: no pipeline run (cfg.FlowRun), no open step (cfg.FlowStepRun), no run holding the install's lock
#  (cfg.PipelineLock), no data sync and no data out started on its own (the jobs' running executions). The same state the
#  updater's run gate reads. Asked again before EVERY range: the moment one of them starts the removal stops between two
#  ranges and the next wake-up goes on. What is left (collections, rows) is recorded in cfg.InstallState 'Housekeeping'.
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataHousekeepingOpenWorkSql {
    <# The settings database, ONE number: the steps still Starting / Running (of any run -- the run gate's rule) plus a
       pipeline run holding the install's lock (cfg.PipelineLock with a run and a heartbeat under 15 minutes old). 0 = no
       pipeline work is going. -1 = the run records are not there. #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.FlowStepRun') IS NULL BEGIN SELECT CAST(-1 AS int); RETURN; END
DECLARE @n int = (SELECT COUNT(*) FROM cfg.FlowStepRun WHERE State IN (N'Starting', N'Running'));
IF OBJECT_ID(N'cfg.PipelineLock') IS NOT NULL
    SET @n += (SELECT COUNT(*) FROM cfg.PipelineLock WHERE LockId = N'install' AND FlowRunId IS NOT NULL AND Holder IS NOT NULL
                  AND HeartbeatUtc >= DATEADD(minute, -15, SYSUTCDATETIME()));
SELECT @n;
'@
}

function Get-SIDataHousekeepingRebuildSql {
    <# 3.1.130: 1 = the database rebuilds an index of a large table in one go, or undoes it (its session holds the lock of
       SI-IndexBuild.ps1 SIPartitionBuildAppLock, the same name); 0 = not, or not readable. Nothing is taken, no right is needed. #>
    "SET NOCOUNT ON; DECLARE @b int = 0; BEGIN TRY SET @b = CASE WHEN APPLOCK_TEST(N'public', N'SecurityInsight.PartitionBuild', N'Exclusive', N'Session') = 0 THEN 1 ELSE 0 END; END TRY BEGIN CATCH SET @b = 0; END CATCH; SELECT @b;"
}

function Get-SIDataHousekeepingBusy {
    <#
        Is anything going that the clean-up must give way to? -SettingsInvoke: the settings database (run records).
        -JobRunning { param($Job) } -> @{ Execution; StartedUtc } or $null (the job's running execution; a 404 = the job is not
        installed = not running); -Jobs: the job keys asked (asset-datasync, data-out). Returns @{ Busy; Known; Run (a pipeline
        run is going); Why }. NEVER throws. FAIL SAFE: anything that cannot be read = Known $false, Busy $true -- nothing is
        removed. No -JobRunning (a host that cannot list executions): the jobs are not asked, said in Why.
        3.1.130 -Rebuild (the clean-up asks it): a rebuild of a large table in one go is busy too -- a delete beside it is slow and
        makes the rebuild believe that somebody waits for the table. A lock that cannot be read = as before 3.1.130.
    #>
    param([scriptblock]$SettingsInvoke, [scriptblock]$JobRunning, [string[]]$Jobs = @(), [switch]$Rebuild)
    $o = { param([bool]$busy, [bool]$known, [bool]$run, [string]$why) [pscustomobject]@{ Busy = $busy; Known = $known; Run = $run; Why = $why } }
    if (-not $SettingsInvoke) { return (& $o $true $false $false 'the run records cannot be read here') }
    $runs = $null
    try { $runs = [int](& $SettingsInvoke "IF OBJECT_ID('cfg.FlowRun') IS NULL SELECT CAST(-1 AS int) ELSE SELECT COUNT(*) FROM cfg.FlowRun WHERE State = N'Running'" @{} 'scalar') } catch { $runs = $null }
    if ($null -eq $runs -or $runs -lt 0) { return (& $o $true $false $false 'the run records could not be read') }
    if ($runs -gt 0) { return (& $o $true $true $true 'a pipeline run is running') }
    $open = $null
    try { $open = [int](& $SettingsInvoke (Get-SIDataHousekeepingOpenWorkSql) @{} 'scalar') } catch { $open = $null }
    if ($null -eq $open -or $open -lt 0) { return (& $o $true $false $false 'the run records could not be read') }
    if ($open -gt 0) { return (& $o $true $true $true 'a pipeline step is still running') }
    if ($Rebuild) {
        $going = 0; try { $going = [int](& $SettingsInvoke (Get-SIDataHousekeepingRebuildSql) @{} 'scalar') } catch { $going = 0 }
        if ($going -eq 1) { return (& $o $true $true $false 'the findings table is being rebuilt') }
    }
    $notAsked = ''
    if (-not $JobRunning) { if (@($Jobs).Count) { $notAsked = ' (the jobs'' executions cannot be read on this host -- not asked)' } }
    else {
        foreach ($j in @($Jobs | Where-Object { $_ })) {
            $x = $null
            try { $x = & $JobRunning $j }
            catch {
                if ("$($_.Exception.Message)" -match '404|ResourceNotFound|not found') { continue }
                return (& $o $true $false $false ('whether caj-si-{0} runs could not be read ({1})' -f $j, $_.Exception.Message))
            }
            if ($x) {
                $what = switch ($j) { 'asset-datasync' { 'a data sync' } 'data-out' { 'a data out' } default { 'caj-si-' + $j } }
                $ex = if ($x.PSObject.Properties['Execution'] -and $x.Execution) { ' ({0})' -f $x.Execution } else { '' }
                return (& $o $true $true $false ('{0} is running{1}' -f $what, $ex))
            }
        }
    }
    & $o $false $true $false ('no pipeline run, data sync or data out is going' + $notAsked)
}

function Get-SIDataHousekeepingLeftSql {
    <#
        The DATA database, ONE row: what the clean-up still has to remove -- Collections (marked collections of both grains
        with rows left) and Rows (NULL = the database has no retention mark yet). Index reads only, never a COUNT over
        sidata.Finding: per marked Detailed collection the first and the last FindingId (the key span, never too low; the
        removal goes from the lowest key up), per marked Summary load its loaded Rows while a row is left (an upper bound).
    #>
    @'
SET NOCOUNT ON;
DECLARE @c int = 0, @sc int = 0, @d bigint = NULL, @s bigint = NULL;
IF OBJECT_ID(N'sidata.Collection') IS NOT NULL AND OBJECT_ID(N'sidata.Finding') IS NOT NULL AND COL_LENGTH(N'sidata.Collection', N'RetiredAt') IS NOT NULL
    EXEC sp_executesql N'SELECT @c = COUNT(*), @d = ISNULL(SUM(x.F), 0)
FROM sidata.Collection AS c
CROSS APPLY (SELECT (SELECT TOP (1) f.FindingId FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId ORDER BY f.FindingId DESC) - (SELECT TOP (1) f.FindingId FROM sidata.Finding AS f WHERE f.CollectionId = c.CollectionId ORDER BY f.FindingId ASC) + 1 AS F) AS x
WHERE c.Kind = N''Detailed'' AND c.RetiredAt IS NOT NULL AND x.F IS NOT NULL;', N'@c int OUTPUT, @d bigint OUTPUT', @c = @c OUTPUT, @d = @d OUTPUT;
IF OBJECT_ID(N'sidata.SummaryLoad') IS NOT NULL AND OBJECT_ID(N'sidata.SummaryRow') IS NOT NULL AND COL_LENGTH(N'sidata.SummaryLoad', N'RetiredAt') IS NOT NULL
    EXEC sp_executesql N'SELECT @sc = COUNT(*), @s = ISNULL(SUM(CASE WHEN l.[Rows] > 0 THEN CAST(l.[Rows] AS bigint) ELSE CAST(1 AS bigint) END), 0)
FROM sidata.SummaryLoad AS l
WHERE l.RetiredAt IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.SummaryRow AS r WHERE r.CollectionTime = l.CollectionTime);', N'@sc int OUTPUT, @s bigint OUTPUT', @sc = @sc OUTPUT, @s = @s OUTPUT;
SELECT @c + @sc AS Collections, CASE WHEN @d IS NULL AND @s IS NULL THEN CAST(NULL AS bigint) ELSE ISNULL(@d, 0) + ISNULL(@s, 0) END AS [Rows];
'@
}

function Get-SIDataHousekeepingRecordSql {
    <# The ONE statement that records the clean-up's progress in cfg.InstallState 'Housekeeping' (settings database). #>
    @'
SET NOCOUNT ON;
IF OBJECT_ID('cfg.InstallState') IS NOT NULL
BEGIN
    IF EXISTS (SELECT 1 FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'Housekeeping')
        UPDATE cfg.InstallState SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'Housekeeping';
    ELSE
        INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'Housekeeping', @Value, NULL, @By);
END
'@
}

function Get-SIDataHousekeepingValue {
    <#
        PURE. The recorded progress: compact JSON under 400 characters -- { state (removing | paused | done | failed),
        collectionsLeft, rowsLeft (null = not known), removedRows (this wake-up), lastRemovedAt (the last wake-up that removed
        rows; kept from the record before), why (at most 160 characters), at }.
        2026-11-10 the pace, each only when known: ranges (the key ranges the next wake-up removes at once), rate (rows a
        minute the last full wake-up with nothing going reached, over its whole wake-up interval), need (rows a minute that
        finish before the next scheduled run), behind (since when the clean-up cannot keep up at the pace the database's load
        allows -- the heartbeat's si-data-1405), tail (seconds the last wake-up needed after its removal). The why is cut
        further when the whole value would not fit its 400 characters.
    #>
    param([ValidateSet('removing', 'paused', 'done', 'failed')][string]$State = 'done', $CollectionsLeft = $null, $RowsLeft = $null, [long]$RemovedRows = 0,
          $LastRemovedAtUtc = $null, [string]$Why = '', [datetime]$AtUtc = [datetime]::UtcNow,
          $Ranges = $null, $RatePerMin = $null, $NeedPerMin = $null, $BehindSinceUtc = $null, $TailSeconds = $null,
          # #1666 (3.1.90): the run the in-run verdict last judged (its start) and the rows left when it began
          $RunStartUtc = $null, $RunLeft = $null,
          # review P8: the runs in a row whose rows left grew (behind from two)
          $RunGrew = $null,
          # #1754 (3.1.110): the share of the time the last measured wake-up worked (< 1 only at one range), the aim (done by;
          # whole minutes) and the minutes from the aim to the run it was set for -- read only by the clean-up itself
          $Share = $null, $AimUtc = $null, $AimRunMinutes = $null)
    $iso = { param($t) if ($null -eq $t) { $null } else { ([datetime]$t).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture) } }
    $w = if ($Why.Length -gt 160) { $Why.Substring(0, 157) + '...' } else { $Why }
    $o = [ordered]@{ state = $State; collectionsLeft = $(if ($null -ne $CollectionsLeft) { [int]$CollectionsLeft } else { $null }); rowsLeft = $(if ($null -ne $RowsLeft) { [long]$RowsLeft } else { $null })
                     removedRows = $RemovedRows; lastRemovedAt = (& $iso $LastRemovedAtUtc); why = $w; at = (& $iso $AtUtc) }
    if ($null -ne $Ranges) { $o['ranges'] = [int]$Ranges }
    if ($null -ne $RatePerMin) { $o['rate'] = [long][Math]::Round([double]$RatePerMin) }
    if ($null -ne $NeedPerMin) { $o['need'] = [long][Math]::Ceiling([double]$NeedPerMin) }
    if ($null -ne $BehindSinceUtc) { $o['behind'] = (& $iso $BehindSinceUtc) }
    if ($null -ne $TailSeconds) { $o['tail'] = [int][Math]::Ceiling([double]$TailSeconds) }
    if ($null -ne $RunStartUtc) { $o['runStart'] = (& $iso $RunStartUtc) }
    if ($null -ne $RunLeft) { $o['runLeft'] = [long]$RunLeft }
    if ($null -ne $RunGrew) { $o['runGrew'] = [int]$RunGrew }
    if ($null -ne $Share) { $o['share'] = [Math]::Round([double]$Share, 2) }
    if ($null -ne $AimUtc) { $o['aim'] = ([datetime]$AimUtc).ToUniversalTime().ToString('yyyy-MM-ddTHH:mmZ', [Globalization.CultureInfo]::InvariantCulture) }
    if ($null -ne $AimUtc -and $null -ne $AimRunMinutes) { $o['aimRun'] = [int]$AimRunMinutes }
    $j = $o | ConvertTo-Json -Compress
    while ($j.Length -ge 400 -and ([string]$o['why']).Length -gt 3) {
        $cut = [string]$o['why']; $o['why'] = $cut.Substring(0, [Math]::Max(0, $cut.Length - 23)) + '...'
        $j = $o | ConvertTo-Json -Compress
    }
    # #1754: never past 400 -- the pace's own keys go first (without them the next wake-up sets a new aim at full pace)
    foreach ($k in 'aimRun', 'aim', 'share') {
        if ($j.Length -lt 400) { break }
        if ($o.Contains($k)) { $o.Remove($k); $j = $o | ConvertTo-Json -Compress }
    }
    $j
}

function Read-SIDataHousekeepingRecord {
    <# The record before (cfg.InstallState 'Housekeeping') as an object, or $null. Never throws. #>
    param([scriptblock]$SettingsInvoke)
    if (-not $SettingsInvoke) { return $null }
    try {
        $v = & $SettingsInvoke "IF OBJECT_ID('cfg.InstallState') IS NULL SELECT CAST(NULL AS nvarchar(400)) ELSE SELECT Value FROM cfg.InstallState WHERE Name = N'Housekeeping'" @{} 'scalar'
        $v = @(@($v) | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($v -is [System.Collections.IDictionary]) { $v = $v['Value'] }
        if ($v -isnot [string] -or -not $v.Trim().StartsWith('{')) { return $null }
        return ($v | ConvertFrom-Json)
    } catch { return $null }
}

function Write-SIDataHousekeepingProgress {
    <#
        Records (cfg.InstallState 'Housekeeping') and says the clean-up's progress. -Left: Get-SIDataHousekeepingLeftSql's
        row ($null = not read now: the record before keeps its counts -- a paused wake-up never reads the data database).
        Says one line through -Log when rows were removed, and on the first wake-up of each hour while rows wait. Never
        throws. Returns the value recorded.
        2026-11-10 -Pace (a wake-up with nothing going that judged its pace): @{ Ranges; Rate; Need; Behind ($true / $false /
        $null = not judged); Tail } -- what it does not give is kept from the record before; behind keeps its first time while
        it stays behind, and goes once nothing is left.
    #>
    param([scriptblock]$SettingsInvoke, [string]$State, $Left = $null, [long]$RemovedRows = 0, [string]$Why = '', [scriptblock]$Log,
          [datetime]$NowUtc = [datetime]::UtcNow, [string]$By = 'caj-si-flow', [hashtable]$Pace)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $prev = Read-SIDataHousekeepingRecord -SettingsInvoke $SettingsInvoke
    $pv = { param($n) if ($prev -and $prev.PSObject.Properties[$n]) { $prev.$n } else { $null } }
    $asTime = { param($t) if ($null -eq $t) { $null } elseif ($t -is [datetime]) { ([datetime]$t).ToUniversalTime() } else { try { [datetime]::Parse([string]$t, $inv, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $null } } }
    $pk = { param($n) if ($Pace -and $Pace.ContainsKey($n)) { $true } else { $false } }
    $ranges = if (& $pk 'Ranges') { $Pace['Ranges'] } else { & $pv 'ranges' }
    $rate = if ((& $pk 'Rate') -and $null -ne $Pace['Rate']) { $Pace['Rate'] } else { & $pv 'rate' }
    $need = if (& $pk 'Need') { $Pace['Need'] } else { & $pv 'need' }
    $tail = if ((& $pk 'Tail') -and $null -ne $Pace['Tail']) { $Pace['Tail'] } else { & $pv 'tail' }
    # #1666: the run the in-run verdict judged and its rows left at that run's start (kept from the record before)
    $runStart = if ((& $pk 'RunStart') -and $null -ne $Pace['RunStart']) { $Pace['RunStart'] } else { & $asTime (& $pv 'runStart') }
    $runLeft = if ((& $pk 'RunLeft') -and $null -ne $Pace['RunLeft']) { $Pace['RunLeft'] } else { & $pv 'runLeft' }
    $runGrew = if ((& $pk 'RunGrew') -and $null -ne $Pace['RunGrew']) { $Pace['RunGrew'] } else { & $pv 'runGrew' }
    # #1754 (3.1.110): the share worked, the aim and its minutes to the run -- a given Aim key ($null = none any more) replaces both
    $share = if ((& $pk 'Share') -and $null -ne $Pace['Share']) { $Pace['Share'] } else { & $pv 'share' }
    $aim = & $asTime (& $pv 'aim'); $aimRun = & $pv 'aimRun'
    if (& $pk 'Aim') { $aim = & $asTime $Pace['Aim']; $aimRun = $(if ((& $pk 'AimRun')) { $Pace['AimRun'] } else { $null }) }
    $behind = & $asTime (& $pv 'behind')
    if ((& $pk 'Behind') -and $null -ne $Pace['Behind']) { if ([bool]$Pace['Behind']) { if ($null -eq $behind) { $behind = $NowUtc } } else { $behind = $null } }
    $cl = & $pv 'collectionsLeft'; $rl = & $pv 'rowsLeft'
    if ($null -ne $Left) {
        $g = { param($n) $x = if ($Left -is [System.Collections.IDictionary]) { $Left[$n] } elseif ($Left.PSObject.Properties[$n]) { $Left.$n } else { $null }; if ($x -is [System.DBNull]) { $null } else { $x } }
        $cl = & $g 'Collections'; $rl = & $g 'Rows'
    }
    $last = & $pv 'lastRemovedAt'
    if ($RemovedRows -gt 0) { $last = $NowUtc }
    elseif ($last -is [datetime]) { $last = ([datetime]$last).ToUniversalTime() }
    elseif ($last) { try { $last = [datetime]::Parse([string]$last, $inv, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $last = $null } }
    # nothing left at all = done, whatever the wake-up did
    if ($State -ne 'failed' -and $null -ne $cl -and [int]$cl -eq 0) { $State = 'done' }
    # rows left after a wake-up that ended without a stop (a refused collection): still being removed
    if ($State -eq 'done' -and $null -ne $cl -and [int]$cl -gt 0) { $State = 'removing' }
    # nothing left: never behind
    if ($State -eq 'done') { $behind = $null }
    # #1754: nothing left = no aim (the next backlog sets its own)
    if ($State -eq 'done') { $aim = $null; $aimRun = $null }
    $v = Get-SIDataHousekeepingValue -State $State -CollectionsLeft $cl -RowsLeft $rl -RemovedRows $RemovedRows -LastRemovedAtUtc $last -Why $Why -AtUtc $NowUtc `
            -Ranges $ranges -RatePerMin $rate -NeedPerMin $need -BehindSinceUtc $behind -TailSeconds $tail -RunStartUtc $runStart -RunLeft $runLeft -RunGrew $runGrew `
            -Share $share -AimUtc $aim -AimRunMinutes $aimRun
    if ($SettingsInvoke) { try { $null = & $SettingsInvoke (Get-SIDataHousekeepingRecordSql) @{ Value = $v; By = $By } 'nonquery' } catch { if ($Log) { & $Log 'INFO' ('housekeeping: its progress could not be recorded ({0})' -f $_.Exception.Message) } } }
    if ($Log -and ($RemovedRows -gt 0 -or ($NowUtc.ToUniversalTime().Minute -lt 5 -and $null -ne $cl -and [int]$cl -gt 0))) {
        $leftText = if ($null -ne $cl) { [string]::Format($inv, '{0} collection(s){1} left', [int]$cl, $(if ($null -ne $rl) { [string]::Format($inv, ', about {0:N0} row(s)', [long]$rl) } else { '' })) } else { 'what is left is not known yet' }
        $stateText = switch ($State) { 'paused' { 'paused -- ' + $Why } 'removing' { 'removing' } 'done' { 'done' } default { 'not finished -- ' + $Why } }
        & $Log 'OK' ([string]::Format($inv, 'housekeeping: old collections {0}; {1:N0} row(s) removed by this wake-up; {2}', $stateText, $RemovedRows, $leftText))
    }
    $v
}

function Get-SIDataHousekeepingLeaseSql {
    <#
        #1063 (3.0.30): ONE CLEAN-UP AT A TIME. Since the wake-ups during a run (FlowBusy) clean up too, two executions of the
        pipeline runner can reach the clean-up at once (a wake-up during a run, and a Run now or the next run's own start).
        The lease is one row in the settings database, cfg.InstallState 'HousekeepingLease' (Value = the holder, UpdatedAt =
        when it was taken; '' = free). Take: -> 'taken' (free, ours already, or the other holder's lease ran out: older than
        @LeaseSeconds -- an execution that died never holds it for ever) or 'held:<holder> since <time>'; 'none' = the table
        is not there (an install before cfg.InstallState: no lease, as before). Release: frees it only when it is ours.
    #>
    param([Parameter(Mandatory)][ValidateSet('Take', 'Release')][string]$Action)
    if ($Action -eq 'Release') {
        return @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    UPDATE cfg.InstallState SET Value = N'', UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'HousekeepingLease' AND Value = @Holder;
'@
    }
    @'
SET NOCOUNT ON;
IF OBJECT_ID(N'cfg.InstallState') IS NULL BEGIN SELECT N'none'; RETURN; END
BEGIN TRANSACTION;
DECLARE @h NVARCHAR(MAX) = NULL, @at datetime2(0) = NULL;
SELECT @h = Value, @at = UpdatedAt FROM cfg.InstallState WITH (UPDLOCK, HOLDLOCK) WHERE Name = N'HousekeepingLease';
IF @h IS NULL
    INSERT cfg.InstallState (Name, Value, [Version], UpdatedBy) VALUES (N'HousekeepingLease', @Holder, NULL, @By);
ELSE IF @h = N'' OR @h = @Holder OR @at < DATEADD(second, -@LeaseSeconds, SYSUTCDATETIME())
    UPDATE cfg.InstallState SET Value = @Holder, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By WHERE Name = N'HousekeepingLease';
ELSE
BEGIN
    COMMIT TRANSACTION;
    SELECT CONCAT(N'held:', @h, N' since ', CONVERT(nvarchar(20), @at, 126), N'Z');
    RETURN;
END
COMMIT TRANSACTION;
SELECT N'taken';
'@
}

function Enter-SIDataHousekeepingLease {
    <#
        #1063 (3.0.30): takes the clean-up's lease (Get-SIDataHousekeepingLeaseSql). @{ Taken; Why }. NEVER throws. FAIL SAFE:
        a lease that cannot be read or written = not taken (nothing is removed by this wake-up; the next one asks again).
    #>
    param([scriptblock]$SettingsInvoke, [Parameter(Mandatory)][string]$Holder, [int]$LeaseSeconds = 1020, [string]$By = 'caj-si-flow')
    if (-not $SettingsInvoke) { return [pscustomobject]@{ Taken = $false; Why = 'the run records cannot be read here' } }
    $v = $null
    try { $v = & $SettingsInvoke (Get-SIDataHousekeepingLeaseSql -Action Take) @{ Holder = $Holder; LeaseSeconds = [int]$LeaseSeconds; By = $By } 'scalar' }
    catch { return [pscustomobject]@{ Taken = $false; Why = ('whether another clean-up is going could not be read ({0})' -f $_.Exception.Message) } }
    $v = @(@($v) | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
    if ($v -is [System.Collections.IDictionary]) { $v = @($v.Values)[0] }
    if ($v -is [string] -and $v.StartsWith('held:')) { return [pscustomobject]@{ Taken = $false; Why = ('another wake-up is removing old collections ({0})' -f $v.Substring(5)) } }
    [pscustomobject]@{ Taken = $true; Why = '' }
}

function Exit-SIDataHousekeepingLease {
    <# #1063 (3.0.30): frees the clean-up's lease when it is ours. Never throws (a lease left behind runs out on its own). #>
    param([scriptblock]$SettingsInvoke, [Parameter(Mandatory)][string]$Holder, [string]$By = 'caj-si-flow')
    if (-not $SettingsInvoke) { return }
    try { $null = & $SettingsInvoke (Get-SIDataHousekeepingLeaseSql -Action Release) @{ Holder = $Holder; By = $By } 'nonquery' } catch { }
}

# ------------------------------------------------------------------------------------------------------------------
#  THE CLEAN-UP FINISHES BEFORE THE NEXT RUN (owner 2026-11-10: "data sync is prio 1, and data clean-up happens when idle" /
#  "just make sure that it finishes before next runs so we dont get to far behind"). Three parts, all inside the pipeline
#  runner's own wake-ups (no job of its own):
#    * THE BUDGET (Get-SIDataHousekeepingWindow): a wake-up with nothing blocking the clean-up removes up to almost the next
#      wake-up of the runner's own schedule, so back-to-back wake-ups remove nearly all the time -- and it ends before that
#      wake-up, which then runs its queue on time;
#    * THE WIDTH (Get-SIDataHousekeepingPacePlan): the key ranges at once that the deadline asks for, from the pace the last
#      wake-ups reached, never more than the database's cores, narrower while the database's load holds it back;
#    * THE DEADLINE (Get-SIDataHousekeepingVerdict): rows left / the minutes to the next scheduled run = the pace needed,
#      against the pace reached. Short and not yet at its widest: wider next time. Short at its widest (or the load held it
#      back, or no wake-up is left before the run): it says so and the heartbeat raises si-data-1405 (the support ticket) --
#      a backlog never grows unseen.
#    * #1754 (3.1.110, a ring-2 install's database at its limit ~3 h after every run while the next run was ~15 h away):
#      THE AIM AND THE SHARE (Get-SIDataHousekeepingAim / -Share / -Breath) -- well ahead of the run, one key range works only
#      the share of the time a fixed aim half way to the run asks for, with a breath after each wave; the full pace and the
#      width above as soon as that is not enough, and after the aim. The deadline verdict and its si-data-1405 are unchanged.
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataCronMinutes {
    <#
        PURE. The minutes of the hour a five-field cron wakes at when it wakes EVERY hour of every day ('<minutes> * * * *';
        the minutes as *, */N, a, a-b, a-b/N or a list of them), sorted and distinct. $null for any other cron (an hour, a
        day, a month or a weekday of its own): not known here.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Cron)
    $f = @(("$Cron").Trim() -split '\s+' | Where-Object { $_ })
    if ($f.Count -ne 5) { return $null }
    foreach ($x in $f[1..4]) { if ($x -ne '*') { return $null } }
    $set = New-Object 'System.Collections.Generic.SortedSet[int]'
    foreach ($part in ($f[0] -split ',')) {
        $step = 1; $range = $part
        if ($part -match '^(.+)/(\d+)$') { $range = $Matches[1]; $step = [int]$Matches[2] }
        if ($step -lt 1) { return $null }
        if ($range -eq '*') { $lo = 0; $hi = 59 }
        elseif ($range -match '^(\d+)-(\d+)$') { $lo = [int]$Matches[1]; $hi = [int]$Matches[2] }
        elseif ($range -match '^\d+$') { $lo = [int]$range; $hi = $(if ($part -match '/') { 59 } else { $lo }) }
        else { return $null }
        if ($lo -lt 0 -or $hi -gt 59 -or $lo -gt $hi) { return $null }
        for ($m = $lo; $m -le $hi; $m += $step) { [void]$set.Add($m) }
    }
    if ($set.Count -eq 0) { return $null }
    , [int[]]@($set)
}

function Get-SIDataHousekeepingWindow {
    <#
        PURE. How long ONE wake-up of the pipeline runner removes old data: up to almost its NEXT wake-up, from the runner's
        own schedule (-Cron: the flow job's cron; one that does not wake every hour: -DefaultCron, the schedule the runner
        gets at install). The removal ends -ReserveSeconds before that wake-up (the caller: two range aims, plus what the last
        wake-up needed after its removal) -- a wake-up still running when the next one starts makes that one a clean-up-only
        pass, and its queue (a scheduled run) would wait a wake-up. Returns @{ IntervalSeconds (the shortest gap between two
        wake-ups); NextWakeUtc; DeadlineUtc; BudgetSeconds (whole seconds, at least 1: the first range of a wake-up always
        runs); Source ('schedule' | 'default') }.
    #>
    param([AllowEmptyString()][AllowNull()][string]$Cron, [Parameter(Mandatory)][datetime]$NowUtc, [double]$ReserveSeconds = 10, [string]$DefaultCron = '*/5 * * * *')
    $src = 'schedule'
    $mins = Get-SIDataCronMinutes -Cron $Cron
    if ($null -eq $mins) { $src = 'default'; $mins = Get-SIDataCronMinutes -Cron $DefaultCron }
    if ($null -eq $mins) { $mins = [int[]]@(0) }
    $now = $NowUtc.ToUniversalTime()
    $gap = 60
    for ($i = 0; $i -lt $mins.Count; $i++) {
        $nx = if ($i + 1 -lt $mins.Count) { $mins[$i + 1] } else { $mins[0] + 60 }
        if (($nx - $mins[$i]) -lt $gap) { $gap = $nx - $mins[$i] }
    }
    $hour = [datetime]::new($now.Year, $now.Month, $now.Day, $now.Hour, 0, 0, [DateTimeKind]::Utc)
    $next = $null
    foreach ($m in $mins) { $t = $hour.AddMinutes($m); if ($t -gt $now) { $next = $t; break } }
    if ($null -eq $next) { $next = $hour.AddHours(1).AddMinutes($mins[0]) }
    $deadline = $next.AddSeconds(-[Math]::Max(0.0, $ReserveSeconds))
    [pscustomobject]@{ IntervalSeconds = [int]($gap * 60); NextWakeUtc = $next; DeadlineUtc = $deadline
                       BudgetSeconds = [int][Math]::Max(1, [Math]::Floor(($deadline - $now).TotalSeconds)); Source = $src }
}

function Get-SIDataHousekeepingPacePlan {
    <#
        PURE. How many key ranges at once THIS wake-up removes (1..-Max, the database's cores): from the ranges the last
        wake-up used (-PrevRanges) and the pace it reached with them (-PrevRate, rows a minute), the pace the deadline needs
        (-NeedPerMin). Needed and measured: the same pace per range, so ceil(ranges x needed / reached) -- wider when it falls
        short, narrower when it is ahead (less load on a database the web app shares). Needed, not measured yet: the ranges of
        last time. No deadline known (no scheduled run) or nothing needed: one range -- today's pace.
    #>
    param([int]$Max = 1, $PrevRanges = $null, $PrevRate = $null, $NeedPerMin = $null)
    $mx = [Math]::Max(1, $Max)
    $w = 1; if ($null -ne $PrevRanges) { try { $w = [int]$PrevRanges } catch { $w = 1 } }
    $w = [Math]::Min($mx, [Math]::Max(1, $w))
    if ($null -eq $NeedPerMin -or [double]$NeedPerMin -le 0) { return 1 }
    $t = $w
    if ($null -ne $PrevRate -and [double]$PrevRate -gt 0) { $t = [int][Math]::Ceiling($w * [double]$NeedPerMin / [double]$PrevRate) }
    [int][Math]::Min($mx, [Math]::Max(1, $t))
}

function ConvertTo-SIDataHousekeepingTime {
    <# PURE. A time from the record (a date, or an ISO text read invariant as UTC) -> a UTC date, or $null. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    if ($Value -is [datetime]) { return ([datetime]$Value).ToUniversalTime() }
    try { return [datetime]::Parse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { return $null }
}

function Get-SIDataHousekeepingAim {
    <#
        PURE. #1754 (3.1.110): THE AIM -- by when a backlog of old data is to be removed with nothing going: a FIXED point
        -Fraction ($script:SIDataHousekeepingAimFraction, 1/2) of the way from the backlog's first wake-up to the next scheduled
        run (-NextUtc). Fixed, never moved on each wake-up (an aim that keeps moving leaves the last rows lingering up to the
        run). The aim of the record (-PrevAimUtc, -PrevAimRunMinutes: its minutes to the run it was set for) is kept while that
        run is still the next one; a new aim when there is none, the record said 'done' (a new backlog), or the next run is
        another one (a new night, a Run now). No next run or nothing left: $null. Returns @{ Aim (whole minutes, UTC);
        AimRun (minutes from the aim to the run); New ($true = set now: this wake-up goes at the full pace and measures it);
        Passed ($true = the aim is reached: the full pace and today's width against the run) }.
    #>
    param([Parameter(Mandatory)][datetime]$NowUtc, $NextUtc = $null, $PrevAimUtc = $null, $PrevAimRunMinutes = $null, [string]$PrevState = '',
          $RowsLeft = $null, [double]$Fraction = $script:SIDataHousekeepingAimFraction)
    if ($null -eq $NextUtc -or $null -eq $RowsLeft -or $RowsLeft -is [System.DBNull] -or [long]$RowsLeft -le 0) { return $null }
    $now = $NowUtc.ToUniversalTime(); $next = ([datetime]$NextUtc).ToUniversalTime()
    if ($next -le $now) { return $null }
    $f = if ($Fraction -gt 0 -and $Fraction -le 1) { $Fraction } else { 0.5 }
    $pa = ConvertTo-SIDataHousekeepingTime $PrevAimUtc
    $pr = $null; if ($null -ne $PrevAimRunMinutes) { try { $pr = [double]$PrevAimRunMinutes } catch { $pr = $null } }
    if ($null -ne $pa -and $null -ne $pr -and $PrevState -ne 'done' -and [Math]::Abs(($next - $pa).TotalMinutes - $pr) -lt 1) {
        return [pscustomobject]@{ Aim = $pa; AimRun = [int]$pr; New = $false; Passed = ($now -ge $pa) }
    }
    $a = $now.AddMinutes(($next - $now).TotalMinutes * $f)
    $a = [datetime]::new($a.Year, $a.Month, $a.Day, $a.Hour, $a.Minute, 0, [DateTimeKind]::Utc)
    [pscustomobject]@{ Aim = $a; AimRun = [int][Math]::Round(($next - $a).TotalMinutes); New = $true; Passed = ($now -ge $a) }
}

function Get-SIDataHousekeepingShare {
    <#
        PURE. #1754 (3.1.110): THE SHARE -- the part of the time ONE key range works this wake-up (a breath after each wave), in
        [-MinShare, 1]; 1 = the full pace (today's). From the effort the last measured wake-up used (-PrevRanges ranges at
        -PrevShare) and the pace it reached with it (-PrevRate, rows a minute), the pace the AIM asks for (-NeedPerMin):
        effort wanted = ranges x share x need / rate. At or above one range: 1 (the width rule takes it from there). Not
        measured: the share used before (1 when none, or when it used more than one range). Nothing needed / not known: 1.
        -MinShare ($script:SIDataHousekeepingMinShare, 0.1) is a floor on progress, never a cap on the work.
    #>
    param($PrevRanges = $null, $PrevShare = $null, $PrevRate = $null, $NeedPerMin = $null, [double]$MinShare = $script:SIDataHousekeepingMinShare)
    $min = if ($MinShare -gt 0 -and $MinShare -le 1) { $MinShare } else { 0.1 }
    if ($null -eq $NeedPerMin -or [double]$NeedPerMin -le 0) { return 1.0 }
    $s0 = 1.0; if ($null -ne $PrevShare) { try { $s0 = [double]$PrevShare } catch { $s0 = 1.0 } }
    if ($s0 -le 0 -or $s0 -gt 1) { $s0 = 1.0 }
    $w0 = 1; if ($null -ne $PrevRanges) { try { $w0 = [Math]::Max(1, [int]$PrevRanges) } catch { $w0 = 1 } }
    if ($w0 -gt 1) { $s0 = 1.0 }
    if ($null -eq $PrevRate -or [double]$PrevRate -le 0) { return $(if ($w0 -gt 1) { 1.0 } else { [Math]::Max($min, $s0) }) }
    $e = $w0 * $s0 * [double]$NeedPerMin / [double]$PrevRate
    if ($e -ge 1) { return 1.0 }
    [double][Math]::Max($min, [Math]::Ceiling([Math]::Round($e * 100.0, 6)) / 100.0)
}

function Get-SIDataHousekeepingBreath {
    <#
        PURE. #1754 (3.1.110): the breath after one wave that took -WaveMs at -Share: WaveMs x (1 - share) / share, never past
        what is left of the wake-up's budget (-LeftMs), in steps of at most -StepMs (between them the caller asks whether a
        run, a data sync or a data out started). Share 1 (or not a share): none. Emits the steps (ms), one by one (none = no breath).
    #>
    param([long]$WaveMs = 0, [double]$Share = 1, [double]$LeftMs = [double]::PositiveInfinity, [long]$StepMs = $script:SIDataHousekeepingBreathStepMs)
    $steps = New-Object System.Collections.Generic.List[long]
    if ($Share -le 0 -or $Share -ge 1 -or $WaveMs -le 0) { return }
    $total = [Math]::Min([double]$WaveMs * (1.0 - $Share) / $Share, [Math]::Max(0.0, $LeftMs))
    $step = [Math]::Max(1L, $StepMs)
    $rest = [long][Math]::Floor($total)
    while ($rest -gt 0) { $x = [Math]::Min($step, $rest); $steps.Add([long]$x); $rest -= $x }
    $steps.ToArray()
}

function Get-SIDataHousekeepingVerdict {
    <#
        PURE. After a wake-up with nothing going: will the clean-up finish before the next scheduled run?
          -Removed        rows this wake-up removed (findings, recommendations, Summary rows)
          -IntervalSeconds the runner's wake-up interval: the pace reached = -Removed over it (each wake-up covers one)
          -RowsLeft       the rows left now (Get-SIDataHousekeepingLeftSql); -MinutesToNext: to the next scheduled run
          -Width / -Max   the most key ranges this wake-up ran at once / the database's cores; -HeldBack: the database's load
                          held the clean-up back in this wake-up
          -RanFull        the wake-up removed until its budget ended (not paused, not failed, not done) -- only such a
                          wake-up measures a pace; -Done: nothing is left; -PrevRate: the pace measured before
        Returns @{ Rate (this wake-up's, or $null); Need; Short ($true = falls short at the pace reached); Behind ($true = it
        cannot keep up: short at its widest, held back by the load, or no wake-up left before the run; $false; $null = not
        judged); Ranges (the next wake-up's ranges) }.
    #>
    param([long]$Removed = 0, [double]$IntervalSeconds = 300, $RowsLeft = $null, $MinutesToNext = $null, [int]$Width = 1, [int]$Max = 1,
          [bool]$HeldBack = $false, [bool]$RanFull = $false, [bool]$Done = $false, $PrevRate = $null,
          # #1754 (3.1.110): the share of the time this wake-up worked (< 1 = it paced itself, ahead of its aim)
          [double]$Share = 1)
    $w = [Math]::Max(1, $Width); $mx = [Math]::Max(1, $Max)
    $rate = $null; if ($RanFull -and $IntervalSeconds -gt 0) { $rate = [double][Math]::Round($Removed / ($IntervalSeconds / 60.0)) }
    $o = { param($r, $n, $s, $b, $rg) [pscustomobject]@{ Rate = $r; Need = $n; Short = $s; Behind = $b; Ranges = [int][Math]::Min($mx, [Math]::Max(1, $rg)) } }
    if ($Done -or ($null -ne $RowsLeft -and [long]$RowsLeft -le 0)) { return (& $o $rate 0 $false $false 1) }
    if ($null -eq $RowsLeft -or $null -eq $MinutesToNext -or [double]$MinutesToNext -le 0) { return (& $o $rate $null $false $false $w) }
    $need = [double][Math]::Ceiling([double]$RowsLeft / [double]$MinutesToNext)
    $r = if ($null -ne $rate) { $rate } elseif ($null -ne $PrevRate) { [double]$PrevRate } else { $null }
    if (-not $RanFull -or $null -eq $r) { return (& $o $rate $need $null $null $w) }
    if ($r -lt $need) {
        $last = [double]$MinutesToNext -le ($IntervalSeconds / 60.0)
        # #1754: short while it paced itself below the full pace is never behind -- it has the rest of the time to go faster
        # (the next wake-up's share rises); the last wake-up before the run still is
        if ($Share -gt 0 -and $Share -lt 1 -and -not $last) { return (& $o $rate $need $true $false $w) }
        if ($w -ge $mx -or $HeldBack -or $last) { return (& $o $rate $need $true $true $w) }
        $wider = if ($r -gt 0) { [int][Math]::Ceiling($w * $need / $r) } else { $mx }
        return (& $o $rate $need $true $false ([Math]::Max($w + 1, $wider)))
    }
    & $o $rate $need $false $false $(if ($r -gt 0) { [int][Math]::Ceiling($w * $need / $r) } else { $w })
}

function Get-SIDataHousekeepingRunVerdict {
    <#
        PURE. #1666 (3.1.90, measured at a large install whose runs follow each other: the rows of retired collections grew
        5.90 M -> 7.90 M in five days while every wake-up ran during a run, and no "behind" was ever said -- the verdict ran only
        on a wake-up with nothing going, which never came). THE VERDICT WHILE A RUN GOES, once per run: at the first in-run
        wake-up of a NEW run (-RunStartUtc differs from the record's -PrevRunStartUtc), the rows left now (-RowsLeft) against
        the rows left when the run before began (-PrevRunLeft). More now = the clean-up removed less over that run than it
        added (Grew). Review P8: BEHIND only when that happened over TWO runs in a row (-PrevGrewRuns: the runs in a row before
        this one that grew) -- one run's growth (a large collection, Patch Tuesday) is said, never a ticket, and not judged (Behind $null: an existing "behind" stays). Behind $true (the
        heartbeat raises si-data-1405); judged and not behind: $false. Not a new run, or a count not known: not judged (Behind
        $null). Returns @{ NewRun; Grew; GrewRuns; Behind; RunStart; RunLeft } (GrewRuns, RunStart, RunLeft: what the record keeps).
    #>
    param($RunStartUtc = $null, $RowsLeft = $null, $PrevRunStartUtc = $null, $PrevRunLeft = $null, [int]$PrevGrewRuns = 0)
    $o = { param($n, $g, $gr, $b, $s, $l) [pscustomobject]@{ NewRun = [bool]$n; Grew = $g; GrewRuns = $gr; Behind = $b; RunStart = $s; RunLeft = $l } }
    if ($null -eq $RunStartUtc) { return (& $o $false $null $null $null $null $null) }
    $rs = ([datetime]$RunStartUtc).ToUniversalTime()
    $prev = $null; if ($null -ne $PrevRunStartUtc) { try { $prev = ([datetime]$PrevRunStartUtc).ToUniversalTime() } catch { $prev = $null } }
    if ($null -ne $prev -and [Math]::Abs(($prev - $rs).TotalSeconds) -lt 1) { return (& $o $false $null $null $null $null $null) }
    if ($null -eq $RowsLeft) { return (& $o $true $null $null $null $null $null) }
    $left = [long]$RowsLeft
    if ($null -eq $prev -or $null -eq $PrevRunLeft) { return (& $o $true $null 0 $null $rs $left) }
    $grew = ($left -gt [long]$PrevRunLeft)
    $runs = if ($grew) { [Math]::Max(0, $PrevGrewRuns) + 1 } else { 0 }
    # review S1: one growing run is not judged (Behind $null) -- an existing "behind" stays; $false only when it did not grow
    $bh = if (-not $grew) { $false } elseif ($runs -ge 2) { $true } else { $null }
    & $o $true $grew $runs $bh $rs $left
}

function Get-SIDataHousekeepingWidthMax {
    <#
        How many key ranges the clean-up may remove at once on this seam: the database's cores (Get-SIDataFillWorkers) when the
        seam hands out connections and the helper that runs several ranges at once on their own connections is there (the data
        sync's field fill: SI-DataViewContext.ps1, in both editions -- the CALLER loads it, in its own scope, so the removal
        after this finds it); a seam without connections: one at a time. Returns @{ Max; ConnectionInfo ($null = one at a
        time) }. Never throws.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    $max = 1; $ci = $null
    try {
        if ($Invoke.PSObject.Properties['SIConnectionInfo'] -and $Invoke.SIConnectionInfo) { $ci = $Invoke.SIConnectionInfo }
        if ($ci -and (Get-Command -Name Invoke-SIDataParallelRanges -ErrorAction SilentlyContinue) -and (Get-Command -Name Get-SIDataFillWorkers -ErrorAction SilentlyContinue)) {
            try { $max = [int](Get-SIDataFillWorkers -Invoke $Invoke) } catch { $max = 1 }
        } else { $ci = $null }
    } catch { $max = 1; $ci = $null }
    [pscustomobject]@{ Max = [Math]::Max(1, $max); ConnectionInfo = $ci }
}

function Invoke-SIDataStoppedRunCleanup {
    <#
        THE PIPELINE RUNNER'S CALL (#816). -Invoke: the data database (sql, params, mode 'reader' | 'nonquery' | 'scalar');
        -SettingsInvoke: the settings database (cfg.FlowRun, cfg.InstallState), same seam. Does nothing -- not one statement on
        the data database -- while a pipeline run is running, or when that cannot be read. NEVER throws. Returns
        @{ Status (ok | skipped | failed); Why; Retention (Invoke-SIDataCollectionRetention's result); Loading; LoadingRows }.
        #882 -RaRunning { } -> @{ Execution; StartedUtc } or $null (the Risk Analysis Detailed job's running execution; a throw
        = cannot be read): WHILE a pipeline run is running, a Detailed collection still 'Loading' that NO live run owns
        (Get-SIDataLoadingOwnerFloor) is MARKED retired at once -- never derived, prepared or shown again -- and its rows are
        removed by a later wake-up with no run running (Finish). Only those ('stopped run'); never a complete collection,
        never the published one, never a result waiting for the data sync, never the collection the live run writes -- the
        plan AND the database's mark refuses them. Without the seam a running run means nothing is touched, as before.
        #1038 part 3 -- THE ONE HOUSEKEEPING PATH. With nothing going (Get-SIDataHousekeepingBusy: no pipeline run, no open
        step, no run holding the install's lock, no data sync and no data out -- -JobRunning / -Jobs, the jobs' running
        executions, also one started by hand) every marked collection is removed; that is asked again before EVERY range and
        batch, and the moment one starts the removal stops between two ranges. #1063 (owner 2026-11-03: "Both"): WHILE a
        pipeline run goes (with -RaRunning), the #882 marks are made AND the rows of collections marked BEFORE the run began
        are removed (#892's -FinishOnly guards), paced by the database's load, giving way to a data out. It never removes the newest complete collection
        or the one before it (#717 -- the plan and the database's mark), nor any of the newest -KeepCollections (#1218), never the published one. Progress -- collections and
        rows left, paused and why -- is recorded in cfg.InstallState 'Housekeeping' (Write-SIDataHousekeepingProgress); the
        hourly heartbeat sends the rows left (Pipeline.housekeepingRowsLeft). Never blocks or fails anything else.
        #1063 (3.0.30): reached by EVERY wake-up of the runner, also one during a run (the container entry's FlowBusy path,
        SI_FLOW_HOUSEKEEPING_ONLY) -- ONE clean-up at a time: the lease (Enter-SIDataHousekeepingLease, -Holder = this
        execution, held at most -TimeBudgetSeconds + 15 min); a wake-up that finds it held does nothing (Status skipped,
        LeaseHeld) and records nothing -- the holder records the progress.
        2026-11-10 (owner: "just make sure that it finishes before next runs") -WakeCron (the flow job's own schedule; '' =
        the fixed -TimeBudgetSeconds, as before): THE BUDGET -- a wake-up removes up to almost the next wake-up
        (Get-SIDataHousekeepingWindow), also one during a run; the lease is held for that interval + 15 min, longer than any
        budget. A wake-up with NOTHING going also gets THE WIDTH (several key ranges at once, Get-SIDataHousekeepingPacePlan,
        when the seam hands out connections) and THE DEADLINE (-NextRunUtc { } -> the next scheduled run, or $null when none
        is known): the pace needed against the pace reached (Get-SIDataHousekeepingVerdict), recorded in the progress
        (ranges, rate, need, behind) and said; falling short at the widest the load allows = a WARN line and 'behind', which the
        heartbeat raises as si-data-1405. #1666 (3.1.90) while a run goes: the same load-paced width (one range, wider one a wave on a
        calm database), and once per run the verdict -- rows left now against when the run before began (Get-SIDataHousekeepingRunVerdict).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$SettingsInvoke, [double]$IdleStaleHours = 24,
          [int]$TimeBudgetSeconds = 120, [scriptblock]$Log, [datetime]$NowUtc = [datetime]::UtcNow, [string]$By = 'caj-si-flow',
          [scriptblock]$RaRunning, [string]$RaJob = 'risk-analysis-detailed',
          [scriptblock]$JobRunning, [string[]]$Jobs = @('asset-datasync', 'data-out'),
          [string]$Holder = $(if ($env:CONTAINER_APP_JOB_EXECUTION_NAME) { [string]$env:CONTAINER_APP_JOB_EXECUTION_NAME } else { '{0}:{1}' -f [Environment]::MachineName, $PID }),
          [string]$WakeCron = '', [scriptblock]$NextRunUtc,
          # the wake-up's own beat (no fresh beat = dead), called before every range and batch -- at most once a minute by the caller
          [scriptblock]$Beat,
          # #1218: how many complete collections per grain the plan keeps -- the runner passes the count the last data sync
          # decided (Get-SIDataKeepCollectionsForWakeUp); at least 2, not given = 2
          [int]$KeepCollections = 2)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $out = [ordered]@{ Status = 'skipped'; Why = ''; Retention = $null; Loading = $null; LoadingRows = $null; Housekeeping = ''; LeaseHeld = $false }
    $hkStarted = [datetime]::UtcNow
    $leaseTaken = $false
    $inv = [Globalization.CultureInfo]::InvariantCulture
    try {
        if (-not $SettingsInvoke) { $out.Why = 'the run records cannot be read here -- nothing is removed'; return [pscustomobject]$out }
        # 2026-11-10 THE BUDGET: up to almost the next wake-up of the runner's own schedule (the lease outlasts it)
        $win = $null; $leaseFor = [Math]::Max(0, $TimeBudgetSeconds)
        if ($WakeCron) { $leaseFor = [int](Get-SIDataHousekeepingWindow -Cron $WakeCron -NowUtc ([datetime]::UtcNow)).IntervalSeconds }
        # #1063 (3.0.30): one clean-up at a time -- the lease first; held by another wake-up = this one does nothing
        $lease = Enter-SIDataHousekeepingLease -SettingsInvoke $SettingsInvoke -Holder $Holder -LeaseSeconds ($leaseFor + 900) -By $By
        if (-not $lease.Taken) { $out.LeaseHeld = $true; $out.Why = ('{0} -- this wake-up removes nothing' -f $lease.Why); return [pscustomobject]$out }
        $leaseTaken = $true
        $prevRec = $null
        if ($WakeCron) {
            # it ends two range aims before the next wake-up, and the time the last wake-up needed after its removal earlier
            $prevRec = Read-SIDataHousekeepingRecord -SettingsInvoke $SettingsInvoke
            $tail = 0.0; if ($prevRec -and $prevRec.PSObject.Properties['tail'] -and $null -ne $prevRec.tail) { try { $tail = [double]$prevRec.tail } catch { $tail = 0.0 } }
            $win = Get-SIDataHousekeepingWindow -Cron $WakeCron -NowUtc ([datetime]::UtcNow) -ReserveSeconds (2.0 * $script:SIDataRetireAimMs / 1000.0 + $tail)
            $TimeBudgetSeconds = [int]$win.BudgetSeconds
            $out['Window'] = $win
        }
        $busy = Get-SIDataHousekeepingBusy -SettingsInvoke $SettingsInvoke -JobRunning $JobRunning -Jobs $Jobs -Rebuild
        $out['Busy'] = $busy
        if (-not $busy.Known) {
            $out.Why = ('{0} -- nothing removed' -f $busy.Why)
            $out.Housekeeping = Write-SIDataHousekeepingProgress -SettingsInvoke $SettingsInvoke -State 'paused' -Why $busy.Why -Log $Log -NowUtc $NowUtc -By $By
            return [pscustomobject]$out
        }
        $running = if ($busy.Run) { 1 } else { 0 }
        if ($running -gt 0 -and $RaRunning -and $IdleStaleHours -gt 0) {
            # #882: a run is going -- only the 'Loading' collections no live run owns are marked (no row is removed now)
            $own = $null
            try {
                $os = @(@(& $SettingsInvoke (Get-SIDataRaStepOwnerSql) @{ Job = $RaJob } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
                $gv = { param($n) if ($null -eq $os) { $null } elseif ($os -is [System.Collections.IDictionary]) { $os[$n] } else { $os.$n } }
                $open = if ($null -eq $os) { -1 } else { [int](& $gv 'Open') }
                $sinceV = & $gv 'Since'; if ($sinceV -is [System.DBNull]) { $sinceV = $null }
                $unk = [int](& $gv 'Unknown') -eq 1
                $pk = $false; $ps = $null
                try { $px = & $RaRunning; $pk = $true; if ($px -and $px.StartedUtc) { $ps = ([datetime]$px.StartedUtc).ToUniversalTime() } elseif ($px) { $pk = $false } } catch { $pk = $false }
                $own = Get-SIDataLoadingOwnerFloor -OpenSteps $open -StepSince $sinceV -StepUnknown $unk -ProbeKnown $pk -ProbeSince $ps -NowUtc $NowUtc
            } catch { $own = [pscustomobject]@{ Before = $null; Why = $_.Exception.Message } }
            if ($null -eq $own -or $null -eq $own.Before) {
                $out.Why = 'a pipeline run is running and which collection it owns could not be shown ({0}) -- nothing is touched' -f $(if ($own) { $own.Why } else { 'no answer' })
                $out.Housekeeping = Write-SIDataHousekeepingProgress -SettingsInvoke $SettingsInvoke -State 'paused' -Why $busy.Why -Log $Log -NowUtc $NowUtc -By $By
                return [pscustomobject]$out
            }
            $why = [string]::Format([Globalization.CultureInfo]::InvariantCulture, 'its run stopped before it was complete: no live run owns it ({0}; it started before that)', $own.Why)
            $ret = Invoke-SIDataCollectionRetention -Invoke $Invoke -Log $Log -NowUtc $NowUtc -IdleBeforeUtc $own.Before -IdleReason $why -OnlyWhy @('stopped run') -MarkOnly `
                       -RowsRemovedBy 'by a later wake-up of the pipeline runner when no run, data sync or data out is going, in key ranges' -TimeBudgetSeconds $TimeBudgetSeconds
            $out.Retention = $ret
            # #1063 (owner 2026-11-03: "Both" -- clean retired rows during runs, throttled when the database is busy, now; the
            # per-collection partitions next): at an install whose runs go back to back (the large ring 1 install: 7.9 M retired
            # rows, the findings table at 217 GB) a wake-up with nothing going never comes. So, while a run goes, the rows of
            # collections that were marked BEFORE this run started are removed (#892's -FinishOnly, its guards unchanged: the
            # owner floor, marks made before the run start, the database's own check on every statement, never the published
            # one), in key ranges, paced by the database's load (the housekeeping rule: it WAITS while the load is high), inside
            # what is left of this wake-up's time budget. It gives way to a data out (the ServiceNow send) the moment one runs:
            # asked before every range and batch. The next wake-up goes on.
            $runStart = $null
            try {
                $rs = & $SettingsInvoke "IF OBJECT_ID('cfg.FlowRun') IS NULL SELECT CAST(NULL AS datetime2(0)) ELSE SELECT MIN(StartedUtc) FROM cfg.FlowRun WHERE State = N'Running'" @{} 'scalar'
                if ($rs -is [datetime]) { $runStart = [datetime]::SpecifyKind([datetime]$rs, [DateTimeKind]::Utc) }
            } catch { $runStart = $null }
            $left = if ($TimeBudgetSeconds -gt 0) { [int][Math]::Floor($TimeBudgetSeconds - ([datetime]::UtcNow - $hkStarted).TotalSeconds) } else { 0 }
            # 2026-11-10: with the runner's schedule (a budget up to the next wake-up) the first range of a wake-up always runs, as
            # when nothing is going -- a wake-up that reached the clean-up just before the next one still moves it on (the next
            # wake-up during a run is a clean-up-only pass anyway, so one range past it holds nothing back)
            if ($win -and $left -lt 1) { $left = 1 }
            $fin = $null
            # owner 2026-11-10 (the most critical install: its data sync waited 4 h while the in-run removal shared its tables):
            # "data sync is prio 1, and data clean-up happens when idle" -- while a run goes, rows are removed ONLY while no data
            # sync and no data out is running: asked before the first range and before every range and batch; a host that cannot
            # read the jobs removes nothing during a run (the data sync always wins). Marking (above) is unchanged.
            $hkJobRunning = $JobRunning; $hkBeat = $Beat
            $doStop = {
                # asked before every range and batch: the wake-up's own beat goes with it (a long budget is never taken as dead)
                if ($hkBeat) { try { $null = & $hkBeat } catch { } }
                if (-not $hkJobRunning) { return 'whether a data sync runs cannot be read on this host' }
                foreach ($jk in @('asset-datasync', 'data-out')) {
                    $x = $null
                    try { $x = & $hkJobRunning $jk }
                    catch { if ("$($_.Exception.Message)" -match '404|ResourceNotFound|not found') { continue }; return ('whether caj-si-{0} runs could not be read ({1})' -f $jk, $_.Exception.Message) }
                    if ($x) { return $(if ($jk -eq 'asset-datasync') { 'the data sync is running -- it goes first' } else { 'a data out is running' }) }
                }
                ''
            }
            $first = if ($left -gt 0 -and $null -ne $runStart) { [string](& $doStop) } else { '' }
            if ($first) { $out['FinishWaits'] = $first }
            $runPace = $null
            if ($left -gt 0 -and $null -ne $runStart -and -not $first) {
                # #1666 (3.1.90): THE PACE WHILE A RUN GOES follows the database's load, as with nothing going -- it starts at ONE
                # key range and widens one a wave only while the database is calm (never past its cores), narrows the moment
                # the load rises (Invoke-SIDataRetireRangesWide). Measured at a large install: one range at a time removed
                # ~2.5 k rows a minute in the hours no data sync runs, against ~1.5 M rows each run adds. Which collections are
                # removed is unchanged (-FinishOnly and its guards); the data sync and a data out still go first ($doStop).
                if ($Invoke.PSObject.Properties['SIConnectionInfo'] -and $Invoke.SIConnectionInfo -and -not (Get-Command -Name Invoke-SIDataParallelRanges -ErrorAction SilentlyContinue)) {
                    try { $vc = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'pro-data', '_shared', 'SI-DataViewContext.ps1'); if (Test-Path -LiteralPath $vc) { . $vc } } catch { }
                }
                $wm = Get-SIDataHousekeepingWidthMax -Invoke $Invoke
                # widened only on a calm verdict from a load that was READ (CalmOnlyRead): pacing off or a load that cannot be
                # read keeps it at one range
                if ($wm.Max -gt 1 -and $wm.ConnectionInfo) { $runPace = @{ Width = 1; Target = [int]$wm.Max; Max = [int]$wm.Max; ConnectionInfo = $wm.ConnectionInfo; HeldBack = $false; WidthUsed = 0; Log = $Log; CalmOnlyRead = $true; StallSeconds = 60 } }
                $fin = Invoke-SIDataCollectionRetention -Invoke $Invoke -Log $Log -NowUtc $NowUtc -FinishOnly -FinishFloorUtc $own.Before -FinishMarkedBeforeUtc $runStart -TimeBudgetSeconds $left -ShouldStop $doStop -Pace $runPace
            }
            $out['Finished'] = $fin
            $out.Status = if ($ret.Status -eq 'failed' -or ($fin -and $fin.Status -eq 'failed')) { 'failed' } else { 'ok' }
            $finRows = 0L; if ($fin -and $fin.Rows) { foreach ($k in @($fin.Rows.Keys)) { $finRows += [long]$fin.Rows[$k] } }
            $hkLeft = $null
            # #1666: the record says which run the in-run verdict judged last; the first wake-up of a NEW run reads what is left
            # the record read at the start of this wake-up (with the runner's schedule), else read now -- once
            $runRec = if ($null -ne $prevRec) { $prevRec } else { Read-SIDataHousekeepingRecord -SettingsInvoke $SettingsInvoke }
            $rrv = { param($n) if ($runRec -and $runRec.PSObject.Properties[$n]) { $runRec.$n } else { $null } }
            # a date read back as a date (ConvertFrom-Json makes one of an ISO text) is taken as it is, a text parsed invariant UTC --
            # Write-SIDataHousekeepingProgress's own way ($asTime)
            $prevRunStart = $null; $prs = & $rrv 'runStart'
            if ($prs -is [datetime]) { $prevRunStart = ([datetime]$prs).ToUniversalTime() }
            elseif ($prs) { try { $prevRunStart = [datetime]::Parse([string]$prs, $inv, [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal) } catch { $prevRunStart = $null } }
            $newRun = ($null -ne $runStart -and ($null -eq $prevRunStart -or [Math]::Abs(($prevRunStart - $runStart).TotalSeconds) -ge 1))
            if ($finRows -gt 0 -or $NowUtc.ToUniversalTime().Minute -lt 5 -or $newRun) {
                try { $hkLeft = @(@(& $Invoke (Get-SIDataHousekeepingLeftSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 } catch { $hkLeft = $null }
            }
            $runPaceRec = $null
            if ($newRun) {
                $rl = $null; if ($hkLeft) { $x = if ($hkLeft -is [System.Collections.IDictionary]) { $hkLeft['Rows'] } else { $hkLeft.Rows }; if ($null -ne $x -and -not ($x -is [System.DBNull])) { $rl = [long]$x } }
                $pgr = 0; $pgv = & $rrv 'runGrew'; if ($null -ne $pgv) { try { $pgr = [int]$pgv } catch { $pgr = 0 } }
                $rv = Get-SIDataHousekeepingRunVerdict -RunStartUtc $runStart -RowsLeft $rl -PrevRunStartUtc $prevRunStart -PrevRunLeft (& $rrv 'runLeft') -PrevGrewRuns $pgr
                $out['RunVerdict'] = $rv
                if ($null -ne $rv.RunStart) {
                    $runPaceRec = @{ RunStart = $rv.RunStart; RunLeft = $rv.RunLeft; RunGrew = $rv.GrewRuns }
                    if ($null -ne $rv.Behind) { $runPaceRec['Behind'] = [bool]$rv.Behind }
                    if ($rv.Behind -eq $true) {
                        & $Log 'WARN' ([string]::Format($inv, 'housekeeping: the clean-up of old data falls behind while the runs follow each other -- about {0:N0} row(s) wait for removal now, {1:N0} when the run before began, and more after each of the last {2} runs; it removes them only while no data sync runs. Support is told.', $rl, [long](& $rrv 'runLeft'), [int]$rv.GrewRuns))
                    } elseif ($rv.Grew -eq $true) {
                        & $Log 'INFO' ([string]::Format($inv, 'housekeeping: about {0:N0} row(s) wait for removal now, {1:N0} when the run before began -- that run added more than was removed; a second such run in a row is reported', $rl, [long](& $rrv 'runLeft')))
                    }
                }
            }
            if ($null -eq $fin) {
                $out.Why = 'a pipeline run is running -- collections no live run owns were marked; ' + $(if ($out['FinishWaits']) { 'no row is removed now: ' + $out['FinishWaits'] } elseif ($null -eq $runStart) { 'when the run started could not be read, so no row is removed this time' } else { 'no time is left in this wake-up for removing rows' })
                $out.Housekeeping = Write-SIDataHousekeepingProgress -SettingsInvoke $SettingsInvoke -State 'paused' -Left $hkLeft -Why $(if ($out['FinishWaits']) { [string]$out['FinishWaits'] } else { $busy.Why }) -Log $Log -NowUtc $NowUtc -By $By -Pace $runPaceRec
            } else {
                $fState = if ($fin.Status -eq 'failed') { 'failed' } elseif ($fin.Paused) { 'paused' } else { 'removing' }
                $fWhy = if ($fState -eq 'failed') { [string]$fin.Error } elseif ($fState -eq 'paused') { [string]$fin.Paused } else { 'a pipeline run is going: the rows of collections marked before it began are removed, paced by the database''s load' }
                $out.Why = 'a pipeline run is running -- collections no live run owns were marked; the rows of collections marked before this run began are removed in key ranges, paced by the database''s load, inside this wake-up''s time budget'
                $out.Housekeeping = Write-SIDataHousekeepingProgress -SettingsInvoke $SettingsInvoke -State $fState -Left $hkLeft -RemovedRows $finRows -Why $fWhy -Log $Log -NowUtc $NowUtc -By $By -Pace $runPaceRec
            }
            return [pscustomobject]$out
        }
        if ($busy.Busy) {
            $out.Why = ('housekeeping paused: {0} -- the old collections'' rows are removed when nothing is going' -f $busy.Why)
            $out.Housekeeping = Write-SIDataHousekeepingProgress -SettingsInvoke $SettingsInvoke -State 'paused' -Why $busy.Why -Log $Log -NowUtc $NowUtc -By $By
            return [pscustomobject]$out
        }
        # nothing is going: plan, mark and remove -- asked again before EVERY range and batch whether something started
        # (no GetNewClosure: a closure's own module scope cannot see functions dot-sourced into a script; the names are this
        # function's own, so the ranges' callers never shadow them)
        $hkSettings = $SettingsInvoke; $hkJobRunning = $JobRunning; $hkJobs = @($Jobs); $hkBeat = $Beat
        $stop = { if ($hkBeat) { try { $null = & $hkBeat } catch { } }; $hkB = Get-SIDataHousekeepingBusy -SettingsInvoke $hkSettings -JobRunning $hkJobRunning -Jobs $hkJobs -Rebuild; if ($hkB.Busy) { [string]$hkB.Why } else { '' } }
        # 2026-11-10 THE DEADLINE AND THE WIDTH (a wake-up with nothing going): the next scheduled run, the rows left now, the
        # pace that finishes before it -- and the key ranges at once that pace asks for, never more than the database's cores
        $pace = $null; $plan = @{ Next = $null; Need = $null; Rows = $null; Aim = $null; Share = 1.0 }
        $pg = { param($n) if ($prevRec -and $prevRec.PSObject.Properties[$n]) { $prevRec.$n } else { $null } }
        if ($win) {
            if ($NextRunUtc) {
                try { $nx = & $NextRunUtc; if ($nx -is [datetime] -and ([datetime]$nx).ToUniversalTime() -gt [datetime]::UtcNow) { $plan.Next = ([datetime]$nx).ToUniversalTime() } } catch { $plan.Next = $null }
            }
            if ($plan.Next) {
                try {
                    $l0 = @(@(& $Invoke (Get-SIDataHousekeepingLeftSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
                    $r0 = $null; if ($l0) { $r0 = if ($l0 -is [System.Collections.IDictionary]) { $l0['Rows'] } else { $l0.Rows } }
                    if ($null -ne $r0 -and -not ($r0 -is [System.DBNull])) { $plan.Rows = [long]$r0; $plan.Need = [Math]::Ceiling([double]$r0 / [Math]::Max(1.0, ($plan.Next - [datetime]::UtcNow).TotalMinutes)) }
                } catch { $plan.Need = $null; $plan.Rows = $null }
            }
            # #1754 (3.1.110) THE AIM AND THE SHARE: well ahead of the run, the backlog is removed by a fixed aim part way to it
            # (Get-SIDataHousekeepingAim), working only the share of the time that aim asks for (Get-SIDataHousekeepingShare) --
            # the database keeps room instead of sitting at its limit for hours after each run. A new aim (a new backlog) goes at
            # the full pace once and measures it; when even the full pace would not be done by the aim, and once the aim has
            # passed, the share is 1 and today's width against the run applies. The deadline verdict is today's (against the run).
            if ($plan.Next -and $null -ne $plan.Rows -and $plan.Rows -gt 0) {
                $plan.Aim = Get-SIDataHousekeepingAim -NowUtc ([datetime]::UtcNow) -NextUtc $plan.Next -PrevAimUtc (& $pg 'aim') -PrevAimRunMinutes (& $pg 'aimRun') -PrevState ([string](& $pg 'state')) -RowsLeft $plan.Rows
                if ($plan.Aim -and -not $plan.Aim.New -and -not $plan.Aim.Passed) {
                    $needAim = [Math]::Ceiling([double]$plan.Rows / [Math]::Max(1.0, ($plan.Aim.Aim - [datetime]::UtcNow).TotalMinutes))
                    $plan.Share = [double](Get-SIDataHousekeepingShare -PrevRanges (& $pg 'ranges') -PrevShare (& $pg 'share') -PrevRate (& $pg 'rate') -NeedPerMin $needAim)
                }
            }
            $max = 1; $ci = $null
            if ($null -ne $plan.Need -and $plan.Need -gt 0) {
                # the database's cores, and the helper that runs several ranges at once on their own connections (the data
                # sync's field fill: SI-DataViewContext.ps1, in both editions); a seam without connections: one at a time
                if ($Invoke.PSObject.Properties['SIConnectionInfo'] -and $Invoke.SIConnectionInfo) { $ci = $Invoke.SIConnectionInfo }
                if ($ci -and -not (Get-Command -Name Invoke-SIDataParallelRanges -ErrorAction SilentlyContinue)) {
                    try { $vc = [IO.Path]::Combine((Split-Path -Parent (Split-Path -Parent $PSScriptRoot)), 'pro-data', '_shared', 'SI-DataViewContext.ps1'); if (Test-Path -LiteralPath $vc) { . $vc } } catch { }
                }
                if ($ci -and (Get-Command -Name Invoke-SIDataParallelRanges -ErrorAction SilentlyContinue) -and (Get-Command -Name Get-SIDataFillWorkers -ErrorAction SilentlyContinue)) {
                    try { $max = [int](Get-SIDataFillWorkers -Invoke $Invoke) } catch { $max = 1 }
                } else { $ci = $null }
            }
            # #1754: the record's ranges are the ranges the last measured wake-up USED (before 3.1.110: the verdict's next width,
            # which this plan then multiplied by need / rate a second time); a rate measured below the full pace counts per full range
            $pRate = & $pg 'rate'; $pShare = & $pg 'share'
            if ($null -ne $pRate -and $null -ne $pShare) { try { $sv = [double]$pShare; if ($sv -gt 0 -and $sv -lt 1) { $pRate = [double]$pRate / $sv } } catch { } }
            $target = Get-SIDataHousekeepingPacePlan -Max $max -PrevRanges (& $pg 'ranges') -PrevRate $pRate -NeedPerMin $plan.Need
            if ($plan.Share -lt 1) { $target = 1 }
            # every wake-up starts at ONE range and widens one a wave only on a calm database (support ticket 2026-11-10:
            # starting at the planned width drove the database to its limit before the first load reading)
            $pace = @{ Width = 1; Target = $target; Max = [Math]::Max(1, $max); ConnectionInfo = $ci; HeldBack = $false; WidthUsed = 0; Log = $Log; Share = [double]$plan.Share }
        }
        $ret = Invoke-SIDataCollectionRetention -Invoke $Invoke -Log $Log -NowUtc $NowUtc -IdleStaleHours $IdleStaleHours -TimeBudgetSeconds $TimeBudgetSeconds -ShouldStop $stop -Pace $pace -KeepCollections $KeepCollections
        $retEnd = [datetime]::UtcNow
        $out.Retention = $ret
        $out.Status = if ($ret.Status -eq 'failed') { 'failed' } else { 'ok' }
        $removed = @($ret.Removed).Count; $removedRows = if ($ret.Rows) { [long]$ret.Rows['findings'] } else { 0L }
        # the progress: what is left (index reads only), paused / removing / done, recorded and said
        $hkLeft = $null
        try { $hkLeft = @(@(& $Invoke (Get-SIDataHousekeepingLeftSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 } catch { $hkLeft = $null }
        $allRows = 0L; if ($ret.Rows) { foreach ($k in @($ret.Rows.Keys)) { $allRows += [long]$ret.Rows[$k] } }
        $hkState = if ($ret.Status -eq 'failed') { 'failed' } elseif ($ret.PSObject.Properties['Paused'] -and $ret.Paused) { 'paused' } elseif ($ret.Stopped) { 'removing' } else { 'done' }
        $hkWhy = if ($hkState -eq 'failed') { [string]$ret.Error } elseif ($hkState -eq 'paused') { [string]$ret.Paused } elseif ($hkState -eq 'removing') { 'this wake-up''s time budget ended -- the next one goes on' } else { '' }
        # the rows of what is still loading are counted on the first wake-up of each hour, or when something was removed --
        # never every five minutes on a database that may be at its limit
        $withRows = ($NowUtc.ToUniversalTime().Minute -lt 5 -or $removed -gt 0 -or $removedRows -gt 0)
        $st = $null
        if ($withRows) { $st = @(@(& $Invoke (Get-SIDataLoadingStateSql -WithRows) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 }
        if ($st) {
            $g = { param($n) if ($st -is [System.Collections.IDictionary]) { $st[$n] } else { $st.$n } }
            $out.Loading = [int](& $g 'N'); $out.LoadingRows = [long](& $g 'Rows')
            $v = Get-SIDataStoppedRunsValue -Loading $out.Loading -LoadingRows $out.LoadingRows -Removed $removed -RemovedRows $removedRows -Stopped ([bool]$ret.Stopped) -AtUtc $NowUtc
            try { $null = & $SettingsInvoke (Get-SIDataStoppedRunsRecordSql) @{ Value = $v; By = $By } 'nonquery' } catch { & $Log 'INFO' ('collections : the state of stopped runs could not be recorded ({0})' -f $_.Exception.Message) }
            if ($out.Loading -gt 0) { & $Log 'INFO' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'collections : {0} Risk Analysis collection(s) still loading ({1:N0} finding rows) -- removed once they are older than {2:0.#} h with no run running, or a newer run is complete', $out.Loading, $out.LoadingRows, $IdleStaleHours)) }
        }
        # 2026-11-10 THE DEADLINE: the pace reached against the pace that finishes before the next scheduled run
        $hkPace = $null
        if ($win) {
            $leftEnd = $null
            if ($hkLeft) { $le = if ($hkLeft -is [System.Collections.IDictionary]) { $hkLeft['Rows'] } else { $hkLeft.Rows }; if ($null -ne $le -and -not ($le -is [System.DBNull])) { $leftEnd = [long]$le } }
            $counted = 0L; if ($ret.Rows) { foreach ($k in 'findings', 'recommendations', 'summaryRows') { if ($ret.Rows.Contains($k)) { $counted += [long]$ret.Rows[$k] } } }
            $minutes = if ($plan.Next) { ($plan.Next - [datetime]::UtcNow).TotalMinutes } else { $null }
            $used = if ($pace) { [Math]::Max([int]$pace.WidthUsed, 1) } else { 1 }
            $vd = Get-SIDataHousekeepingVerdict -Removed $counted -IntervalSeconds $win.IntervalSeconds -RowsLeft $leftEnd -MinutesToNext $minutes -Width $used -Max $(if ($pace) { [int]$pace.Max } else { 1 }) `
                    -HeldBack ([bool]($pace -and $pace.HeldBack)) -RanFull ($hkState -eq 'removing') -Done ($hkState -eq 'done') -PrevRate (& $pg 'rate') -Share ([double]$plan.Share)
            $out['Verdict'] = $vd
            $out['Plan'] = $plan
            $wasBehind = [bool](& $pg 'behind')
            $nextText = if ($plan.Next) { [string]::Format($inv, '{0:yyyy-MM-dd HH:mm} UTC', $plan.Next) } else { '' }
            if ($vd.Behind -eq $true) {
                if (-not $wasBehind -or $NowUtc.ToUniversalTime().Minute -lt 5) {
                    & $Log 'WARN' ([string]::Format($inv, 'housekeeping: the clean-up of old data cannot keep up -- about {0:N0} row(s) are left and the next run starts {1}; at the pace the database''s load allows ({2:N0} row(s) a minute, {3} key range(s) at a time) it would need {4:N0} a minute. Support is told.', $leftEnd, $nextText, $(if ($null -ne $vd.Rate) { $vd.Rate } else { & $pg 'rate' }), $used, $vd.Need))
                }
            } elseif ($vd.Short -eq $true) {
                & $Log 'OK' ([string]::Format($inv, 'housekeeping: at {0:N0} row(s) a minute the old data would not all be removed before the next run ({1}, {2:N0} a minute needed) -- the next wake-up removes {3} key range(s) at a time', $vd.Rate, $nextText, $vd.Need, $vd.Ranges))
            } elseif ($wasBehind -and $vd.Behind -eq $false) {
                & $Log 'OK' 'housekeeping: the clean-up of old data keeps up again -- it finishes before the next run at the pace reached'
            }
            # #1754: steady pace ahead of the aim -- said on the first wake-up of each hour, or when it starts
            if ($plan.Share -lt 1 -and $plan.Aim -and $hkState -eq 'removing' -and ($NowUtc.ToUniversalTime().Minute -lt 5 -or $null -eq (& $pg 'share') -or [double](& $pg 'share') -ge 1)) {
                & $Log 'OK' ([string]::Format($inv, 'housekeeping: the old data is removed at a steady pace (about {0:0} % of the time) to be done by {1:HH:mm} UTC, well before the next run ({2}) -- the database keeps room for the web app', 100.0 * $plan.Share, $plan.Aim.Aim, $nextText))
            }
            $hkPace = @{ Need = $vd.Need; Behind = $vd.Behind; Tail = ([datetime]::UtcNow - $retEnd).TotalSeconds + 1 }
            # #1754: the ranges USED and the share worked go with the pace they reached (a wake-up that measured none keeps the
            # record's) -- never the verdict's next width, which the next plan would multiply a second time
            if ($null -ne $vd.Rate) { $hkPace['Rate'] = $vd.Rate; $hkPace['Ranges'] = $used; $hkPace['Share'] = [double]$plan.Share }
            # the aim, or none (no next run / nothing left: the next backlog sets its own)
            if ($plan.Aim) { $hkPace['Aim'] = $plan.Aim.Aim; $hkPace['AimRun'] = $plan.Aim.AimRun } elseif ($hkState -eq 'done' -or ($null -ne $plan.Rows -and $plan.Rows -le 0)) { $hkPace['Aim'] = $null }
        }
        $out.Housekeeping = Write-SIDataHousekeepingProgress -SettingsInvoke $SettingsInvoke -State $hkState -Left $hkLeft -RemovedRows $allRows -Why $hkWhy -Log $Log -NowUtc $NowUtc -By $By -Pace $hkPace
    } catch {
        $out.Status = 'failed'; $out.Why = $_.Exception.Message
        & $Log 'WARN' ('collections : stopped runs were not removed this time ({0}) -- nothing current is affected; the next wake-up tries again' -f $_.Exception.Message)
    } finally {
        if ($leaseTaken) { Exit-SIDataHousekeepingLease -SettingsInvoke $SettingsInvoke -Holder $Holder -By $By }
    }
    [pscustomobject]$out
}

# ------------------------------------------------------------------------------------------------------------------
#  HOW FULL THE DATABASE IS (#717 (3)): the space its data uses against its maximum size, read with data rights only (the
#  same reading as the heartbeat's sqlUsedMb / sqlMaxMb). Above -WarnPercent (70) the run says so in plain words.
# ------------------------------------------------------------------------------------------------------------------

function Get-SIDataFillSql {
    # ONE value, 'used|max' in MB -- read as a scalar
    "SET NOCOUNT ON; SELECT CONCAT((SELECT SUM(CAST(FILEPROPERTY(name, 'SpaceUsed') AS bigint)) * 8 / 1024 FROM sys.database_files WHERE type_desc = 'ROWS'), '|', CAST(DATABASEPROPERTYEX(DB_NAME(), 'MaxSizeInBytes') AS bigint) / 1048576);"
}

function Get-SIDataWaitingRowsText {
    <# PURE. #1666 (3.1.90): the fill warning names the rows still waiting for removal, so a full database is not read as too
       many kept collections. -WaitingRows: Get-SIDataHousekeepingLeftSql's Rows ($null / 0 = nothing said). #>
    param($WaitingRows = $null)
    if ($null -eq $WaitingRows -or $WaitingRows -is [System.DBNull] -or [long]$WaitingRows -le 0) { return '' }
    [string]::Format([Globalization.CultureInfo]::InvariantCulture, ' About {0:N0} row(s) of collections SecurityInsight no longer keeps are still waiting to be removed; the space comes back as they are removed.', [long]$WaitingRows)
}

function Read-SIDataWaitingRows {
    <# #1666: the rows of retired collections still waiting for removal (Get-SIDataHousekeepingLeftSql, index reads only), or
       $null. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke)
    try {
        $l = @(@(& $Invoke (Get-SIDataHousekeepingLeftSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($null -eq $l) { return $null }
        $r = if ($l -is [System.Collections.IDictionary]) { $l['Rows'] } else { $l.Rows }
        if ($null -eq $r -or $r -is [System.DBNull]) { return $null }
        return [long]$r
    } catch { return $null }
}

function Get-SIDataFillVerdict {
    <#
        PURE. 'used|max' (MB) -> @{ UsedMb; MaxMb; Percent; Warn; Text }. Percent is $null when either is unknown (a database
        without a maximum, an unreadable value) -- never guessed. Warn = Percent above -WarnPercent.
    #>
    param($Value, [int]$WarnPercent = 70,
          # #1666: the rows of retired collections still waiting for removal -- named in the warning (Get-SIDataWaitingRowsText)
          $WaitingRows = $null)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $o = [ordered]@{ UsedMb = $null; MaxMb = $null; Percent = $null; Warn = $false; Text = '' }
    if ($null -ne $Value -and $Value -isnot [System.DBNull]) {
        $p = ([string]$Value).Split('|'); $n = [long]0
        if ($p.Count -ge 1 -and [long]::TryParse($p[0].Trim(), [Globalization.NumberStyles]::Integer, $inv, [ref]$n) -and $n -ge 0) { $o.UsedMb = $n }
        if ($p.Count -ge 2 -and [long]::TryParse($p[1].Trim(), [Globalization.NumberStyles]::Integer, $inv, [ref]$n) -and $n -gt 0) { $o.MaxMb = $n }
    }
    if ($null -ne $o.UsedMb -and $null -ne $o.MaxMb) {
        $o.Percent = [Math]::Round(100.0 * $o.UsedMb / $o.MaxMb, 1)
        $o.Warn = $o.Percent -gt $WarnPercent
        $o.Text = if ($o.Warn) {
            [string]::Format($inv, 'the Pro database is {0:0.#} % full ({1:0.#} of {2:0.#} GB). SecurityInsight removes old collections by itself; if it keeps filling up, raise the database''s maximum size -- when it is full, nothing new can be stored.', $o.Percent, ($o.UsedMb / 1024.0), ($o.MaxMb / 1024.0)) + (Get-SIDataWaitingRowsText -WaitingRows $WaitingRows)
        } else {
            [string]::Format($inv, 'the Pro database is {0:0.#} % full ({1:0.#} of {2:0.#} GB)', $o.Percent, ($o.UsedMb / 1024.0), ($o.MaxMb / 1024.0))
        }
    }
    [pscustomobject]$o
}

function Get-SIDataFill {
    <# How full the database is (Get-SIDataFillVerdict), said once in the log. Never throws: unreadable = Percent $null, said plainly. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [int]$WarnPercent = 70, [scriptblock]$Log)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $v = $null
    try { $v = & $Invoke (Get-SIDataFillSql) @{} 'scalar' } catch { & $Log 'INFO' ('database    : how full the database is could not be read ({0})' -f $_.Exception.Message) }
    $f = Get-SIDataFillVerdict -Value $v -WarnPercent $WarnPercent
    # #1666: over the warning line, the rows still waiting for removal are named (index reads only, only then)
    if ($f.Warn) { $f = Get-SIDataFillVerdict -Value $v -WarnPercent $WarnPercent -WaitingRows (Read-SIDataWaitingRows -Invoke $Invoke) }
    if ($f.Warn) { & $Log 'WARN' ('database    : ' + $f.Text) }
    elseif ($null -ne $f.Percent) { & $Log 'INFO' ('database    : ' + $f.Text) }
    $f
}

# ------------------------------------------------------------------------------------------------------------------
#  HOW MANY COLLECTIONS ARE KEPT (#1218, owner 2026-11-12, replaces #717's "newest complete + ONE before it"): "Last 7
#  runs" -- "If a database passes 70% full, SI keeps fewer and warns instead of hitting the limit."
#    THE SETTING   SI_Data_KeepCollections: the newest N complete collections per grain keep their findings (default 3 -- owner 2026-11-12;
#                  never below 2 -- the newest and the one before it; a value that is not a whole number = 3).
#    THE DATABASE  no hard cap: while the database is at or above 70 % of its maximum, one collection fewer is kept per run
#                  (never below 2), said in ONE plain warning line (how full, how many kept, what the customer can do: a
#                  larger database tier, or a lower setting). Below 70 % the setting applies again (the removed
#                  collections do not come back; the kept count grows by one per run).
#    PER RUN       the count the data sync decided is stored in sidata.ViewState 'keep-collections' as '<count>|<newest
#                  complete collection time>': a second call in the same run (the data sync marks twice) and the pipeline
#                  runner's wake-ups use it -- one step down per NEW complete collection, never one per call.
# ------------------------------------------------------------------------------------------------------------------

$script:SIDataKeepCollectionsDefault = 3   # owner 2026-11-12 ~20:20Z: "min last 2 plus latest, total 3" (was 7, #1218)
$script:SIDataKeepCollectionsFullPercent = 70

function Get-SIDataKeepCollectionsSetting {
    <# PURE. SI_Data_KeepCollections from a name -> value map: a whole number, at least 2; not set or not a whole number = 3. #>
    param([hashtable]$Globals = @{})
    $raw = if ($Globals.ContainsKey('SI_Data_KeepCollections') -and $null -ne $Globals['SI_Data_KeepCollections']) { "$($Globals['SI_Data_KeepCollections'])".Trim() } else { '' }
    $n = 0
    if (-not $raw -or -not [int]::TryParse($raw, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$n)) { return $script:SIDataKeepCollectionsDefault }
    [Math]::Max(2, $n)
}

function Get-SIDataKeepStateReadSql {
    "SELECT CASE WHEN OBJECT_ID('sidata.ViewState') IS NULL THEN N'' ELSE ISNULL((SELECT TOP (1) Value FROM sidata.ViewState WHERE Name = N'keep-collections'), N'') END AS KeepCollectionsState;"
}

function Get-SIDataKeepStateWriteSql {
    "IF OBJECT_ID('sidata.ViewState') IS NOT NULL BEGIN UPDATE sidata.ViewState SET Value = @Value, UpdatedAt = SYSUTCDATETIME() WHERE Name = N'keep-collections'; IF @@ROWCOUNT = 0 INSERT sidata.ViewState (Name, Value) VALUES (N'keep-collections', @Value); END"
}

function ConvertFrom-SIDataKeepState {
    <# PURE. '<count>|<mark>' -> @{ Keep; Mark }, or $null when it is not that (never guessed). #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return $null }
    $p = ([string]$Value).Split('|')
    $n = 0
    if ($p.Count -lt 2 -or -not [int]::TryParse($p[0].Trim(), [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [ref]$n) -or $n -lt 2) { return $null }
    [pscustomobject]@{ Keep = $n; Mark = $p[1].Trim() }
}

function Get-SIDataKeepCollectionsDecision {
    <#
        PURE. How many complete collections per grain are kept this run.
          -Setting       SI_Data_KeepCollections (Get-SIDataKeepCollectionsSetting)
          -FillPercent   how full the database is (Get-SIDataFillVerdict .Percent; $null = unknown -- the setting applies)
          -Stored        the last decision (ConvertFrom-SIDataKeepState) or $null
          -NewestMark    the newest complete collection's time now (text); -LiveComplete how many complete collections of
                         that grain are kept now (not marked removed)
        Returns @{ Keep; Setting; Full; Percent; Reduced; Mark; Text }. Full = at or above -FullPercent: one fewer than kept
        before (never below 2) when a new complete collection came since the last decision, else the same as decided then.
        Text = the one warning line while Full, else ''.
    #>
    param([int]$Setting = $script:SIDataKeepCollectionsDefault, $FillPercent = $null, $Stored = $null, [string]$NewestMark = '', [int]$LiveComplete = 0,
          [double]$FullPercent = 70, $UsedMb = $null, $MaxMb = $null,
          # #1666: the rows of retired collections still waiting for removal -- named in the warning line
          $WaitingRows = $null)
    $inv = [Globalization.CultureInfo]::InvariantCulture
    $set = [Math]::Max(2, $Setting)
    $full = ($null -ne $FillPercent -and -not ($FillPercent -is [System.DBNull]) -and [double]$FillPercent -ge $FullPercent)
    $keep = $set
    if ($full) {
        if ($Stored -and [int]$Stored.Keep -ge 2 -and [string]$Stored.Mark -eq $NewestMark) {
            # the same newest collection as the last decision (a second call in the same run, a wake-up): no further step
            $keep = [Math]::Min($set, [int]$Stored.Keep)
        } else {
            # a new complete collection since: one fewer than was kept before it came
            $prev = $set
            if ($Stored -and [int]$Stored.Keep -ge 2) { $prev = [Math]::Min($prev, [int]$Stored.Keep) }
            if ($LiveComplete -gt 0) { $prev = [Math]::Min($prev, [Math]::Max(2, $LiveComplete - 1)) }
            $keep = $prev - 1
        }
        $keep = [Math]::Max(2, $keep)
    }
    $text = ''
    if ($full) {
        $size = if ($null -ne $UsedMb -and $null -ne $MaxMb) { [string]::Format($inv, ' ({0:0.#} of {1:0.#} GB)', ([double]$UsedMb / 1024.0), ([double]$MaxMb / 1024.0)) } else { '' }
        $text = if ($keep -lt $set) {
            [string]::Format($inv, 'the Pro database is {0:0.#} % full{1}: SecurityInsight now keeps the findings of the newest {2} complete collections instead of {3}, one fewer each run while it stays this full (never fewer than 2), so it does not reach its limit. To keep {3}: choose a larger database tier, or set fewer collections to keep (SI_Data_KeepCollections).', [double]$FillPercent, $size, $keep, $set)
        } else {
            [string]::Format($inv, 'the Pro database is {0:0.#} % full{1}: SecurityInsight keeps the findings of the newest {2} complete collections, the fewest it keeps. Choose a larger database tier before it is full -- when it is full, nothing new can be stored.', [double]$FillPercent, $size, $keep)
        }
        $text += (Get-SIDataWaitingRowsText -WaitingRows $WaitingRows)
    }
    [pscustomobject]@{ Keep = [int]$keep; Setting = [int]$set; Full = [bool]$full; Percent = $FillPercent; Reduced = ($keep -lt $set); Mark = $NewestMark; Text = $text }
}

function Get-SIDataKeepCollectionsNow {
    <# PURE. From Get-SIDataRetentionStateSql's rows: @{ Mark (the newest complete Detailed collection's time, else the
       newest complete Summary one's, as text; '' = none); LiveComplete (how many complete ones of that grain are not marked) }. #>
    param([AllowEmptyCollection()][object[]]$Collections = @())
    $g = { param($r, [string]$n) $v = $null; if ($r -is [System.Collections.IDictionary]) { if ($r.Contains($n)) { $v = $r[$n] } } elseif ($null -ne $r -and $r.PSObject.Properties[$n]) { $v = $r.$n }; if ($v -is [System.DBNull]) { $null } else { $v } }
    foreach ($grain in 'Detailed', 'Summary') {
        $c = @(foreach ($r in @($Collections)) {
            if ($null -eq $r -or [string](& $g $r 'Grain') -ne $grain -or [string](& $g $r 'Status') -ne 'Complete' -or $null -ne (& $g $r 'RetiredAt')) { continue }
            $t = ConvertTo-SIDataUtc (& $g $r 'CollectionTime'); if ($null -ne $t) { $t }
        })
        if ($c.Count) {
            $newest = @($c | Sort-Object -Descending)[0]
            return [pscustomobject]@{ Mark = (Format-SIDataSqlTime -Time $newest); LiveComplete = $c.Count }
        }
    }
    [pscustomobject]@{ Mark = ''; LiveComplete = 0 }
}

function Resolve-SIDataKeepCollections {
    <#
        THE DATA SYNC'S CALL, once per run before it marks: the keep count of this run (Get-SIDataKeepCollectionsDecision),
        from the setting, how full the database is, the stored last decision and the collections now -- stored again
        (sidata.ViewState 'keep-collections') unless -DryRun. While the database is 70 % full or more: ONE warning line.
        NEVER throws: whatever cannot be read counts as unknown (the setting, or the last decision, applies).
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [int]$Setting = $script:SIDataKeepCollectionsDefault, [switch]$DryRun, [scriptblock]$Log)
    if (-not $Log) { $Log = { param([string]$level, [string]$msg) Write-Host ('[{0}] {1}' -f $level, $msg) } }
    $fill = $null; $stored = $null; $now = [pscustomobject]@{ Mark = ''; LiveComplete = 0 }
    try { $fill = Get-SIDataFillVerdict -Value (& $Invoke (Get-SIDataFillSql) @{} 'scalar') } catch { $fill = $null }
    try { $stored = ConvertFrom-SIDataKeepState -Value (& $Invoke (Get-SIDataKeepStateReadSql) @{} 'scalar') } catch { $stored = $null }
    try { $now = Get-SIDataKeepCollectionsNow -Collections @(@(& $Invoke (Get-SIDataRetentionStateSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) } catch { }
    # #1666: while the database is full, the warning names the rows still waiting for removal (index reads only, only then)
    $waiting = $null
    if ($fill -and $null -ne $fill.Percent -and [double]$fill.Percent -ge $script:SIDataKeepCollectionsFullPercent) { $waiting = Read-SIDataWaitingRows -Invoke $Invoke }
    $d = Get-SIDataKeepCollectionsDecision -Setting $Setting -FillPercent $(if ($fill) { $fill.Percent } else { $null }) -Stored $stored -NewestMark ([string]$now.Mark) -LiveComplete ([int]$now.LiveComplete) `
            -FullPercent $script:SIDataKeepCollectionsFullPercent -UsedMb $(if ($fill) { $fill.UsedMb } else { $null }) -MaxMb $(if ($fill) { $fill.MaxMb } else { $null }) -WaitingRows $waiting
    if ($d.Full) { & $Log 'WARN' ('collections : ' + $d.Text) }
    else { & $Log 'INFO' ([string]::Format([Globalization.CultureInfo]::InvariantCulture, 'collections : the findings of the newest {0} complete collections of each kind are kept (SI_Data_KeepCollections)', $d.Keep)) }
    if (-not $DryRun -and $d.Mark) {
        try { $null = & $Invoke (Get-SIDataKeepStateWriteSql) @{ Value = ('{0}|{1}' -f $d.Keep, $d.Mark) } 'nonquery' } catch { }
    }
    $d
}

function Get-SIDataKeepCollectionsForWakeUp {
    <# The pipeline runner's wake-up: the count the last data sync decided (never more than the setting now), else the
       setting. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [int]$Setting = $script:SIDataKeepCollectionsDefault)
    $set = [Math]::Max(2, $Setting)
    $stored = $null
    try { $stored = ConvertFrom-SIDataKeepState -Value (& $Invoke (Get-SIDataKeepStateReadSql) @{} 'scalar') } catch { $stored = $null }
    if ($stored) { return [int][Math]::Max(2, [Math]::Min($set, [int]$stored.Keep)) }
    $set
}
