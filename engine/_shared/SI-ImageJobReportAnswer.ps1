#Requires -Version 5.1
<#
    SecurityInsight -- MAY THE IMAGE UPDATE JOB SEND ITS STATUS TO INVARDIA? (SI #1713, framework IMAGE-STATUS-15MIN-1 point 5)

    Invardia's shared image-update tool (from 1.2.5) calls this script at the start of EVERY run of caj-si-image-update, named by
    the job's IU_REPORT_HOOK, without arguments. It answers ONE word: 'on' = the customer's telemetry setting lets the job send its
    status; 'off' = nothing is sent; 'unknown' = the setting could not be read (a database that does not answer, no sign-in): nothing is
    sent either, and the tool's log says why. A value nobody knows is 'off'. So a customer's "off" always reaches the job at its next run, also while SecurityInsight's own checks are stopped.

    The setting is SI_Telemetry_Enabled, decided as everywhere in SecurityInsight: the Settings page (cfg.Setting, scope
    'solution'); not set = on. DATA-SI3-030 (framework DATA-IN-SQL-1): the database ONLY, never the job's environment. The
    connection to Invardia: a Pro install (cfg.InstallState 'Edition' = pro) is always connected; any other install only when
    SI_Invardia_Connect says yes -- not set = NOT connected (privacy): 'off', whatever the first setting says.

    RULES OF THE TOOL: it runs in a runspace inside the tool's own process with 30 seconds in all. So: one output object, nothing on
    the error stream, no change of an environment variable or the working folder, no exit call, every connection closed. The sign-in is the job's
    own managed identity (IU_CLIENT_ID, the updater's: it reads this database already) -- no new right, no secret, one SELECT.
    -GetToken / -ReadSetting: test seams. PS 5.1 and 7.
#>
param([scriptblock]$GetToken, [scriptblock]$ReadSetting)

$siAnswer = 'off'
try {
    $server = "$([Environment]::GetEnvironmentVariable('SI_UPDATER_PRO_SQL_SERVER'))".Trim(); $database = "$([Environment]::GetEnvironmentVariable('SI_UPDATER_PRO_SQL_DATABASE'))".Trim()
    $clientId = "$([Environment]::GetEnvironmentVariable('IU_CLIENT_ID'))".Trim()
    if (-not $GetToken) {
        $GetToken = { param($ClientId)
            $u = "$([Environment]::GetEnvironmentVariable('IDENTITY_ENDPOINT'))".Trim(); $h = "$([Environment]::GetEnvironmentVariable('IDENTITY_HEADER'))".Trim()
            if (-not $u -or -not $h) { throw 'this job has no managed identity' }
            $q = '{0}?resource={1}&api-version=2019-08-01&client_id={2}' -f $u, [uri]::EscapeDataString('https://database.windows.net/'), [uri]::EscapeDataString($ClientId)
            [string](Invoke-RestMethod -Method Get -Uri $q -Headers @{ 'X-IDENTITY-HEADER' = $h } -TimeoutSec 7 -ErrorAction Stop).access_token }
    }
    if (-not $ReadSetting) {
        # the rows of the two settings: none = not set on the Settings page. A missing table or any failure THROWS (= off)
        $ReadSetting = { param($Server, $Database, $Token)
            $csb = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
            $csb['Data Source'] = ('tcp:{0},1433' -f $(if ($Server -match '\.') { $Server } else { $Server + '.database.windows.net' })); $csb['Initial Catalog'] = $Database
            $csb['Encrypt'] = $true; $csb['TrustServerCertificate'] = $false; $csb['Connect Timeout'] = 10; $csb['Pooling'] = $false; $csb['ConnectRetryCount'] = 0
            $cn = New-Object System.Data.SqlClient.SqlConnection($csb.ConnectionString)
            try {
                $cn.AccessToken = $Token; $cn.Open()
                $cmd = $cn.CreateCommand(); $cmd.CommandTimeout = 7   # limit-ok: the image tool gives this script 30 s in all; no answer in time = nothing is sent in this run
                $cmd.CommandText = "SELECT Name, ValueJson, KeyVaultSecretName FROM cfg.Setting WHERE Scope = N'solution' AND Name IN (N'SI_Telemetry_Enabled', N'SI_Invardia_Connect') UNION ALL SELECT N'(edition)', Value, NULL FROM cfg.InstallState WHERE Name = N'Edition';"
                $rd = $cmd.ExecuteReader()
                while ($rd.Read()) { [pscustomobject]@{ Name = $rd.GetString(0); Value = $(if ($rd.IsDBNull(1)) { $null } else { $rd.GetString(1) }); Secret = $(if ($rd.IsDBNull(2)) { '' } else { $rd.GetString(2) }) } }
                $rd.Close()
            } finally { $cn.Dispose() } }
    }
    if (-not $server -or -not $database -or -not $clientId) { throw 'the job does not name the database or its identity' }
    # the sign-in for the database goes to Azure SQL only
    if ($server -notmatch '^[A-Za-z0-9-]+(\.database\.windows\.net)?$') { throw 'the database server is not an Azure SQL server' }
    $token = "$(& $GetToken $clientId)".Trim(); if (-not $token) { throw 'no sign-in' }
    $rows = @(& $ReadSetting $server $database $token)
    # one setting's word: the Settings page only ('' = not set); DATA-SI3-030: never the job's environment
    $word = { param([string]$Name)
        $r = @($rows | Where-Object { "$($_.Name)" -eq $Name }); if ($r.Count -gt 1) { throw 'the setting is there twice' }
        if ($r.Count -and "$($r[0].Secret)".Trim()) { throw 'the setting names a secret' }
        $w = ''; if ($r.Count) { $v = $r[0].Value; try { $v = "$v" | ConvertFrom-Json -ErrorAction Stop } catch { $v = $r[0].Value }; $w = "$v" }
        $w.Trim().Trim('$').ToLowerInvariant() }
    $text = & $word 'SI_Telemetry_Enabled'; $conn = & $word 'SI_Invardia_Connect'; $edition = & $word '(edition)'
    # telemetry: a clear yes, or not set (the default is on); a value nobody knows is off. The connection: a Pro install always;
    # any other install only on a clear yes
    $connected = ($edition -eq 'pro') -or ($conn -in 'true', '1', 'on', 'yes', 'connected')
    if ((-not $text -or $text -in 'true', '1', 'on', 'yes', 'enabled') -and $connected) { $siAnswer = 'on' }
} catch { $siAnswer = 'unknown' }
$siAnswer
