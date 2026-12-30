#Requires -Version 5.1
<#
    SECURITYINSIGHT -- WHERE A CREDENTIAL MAY GO. PURE checks, each returning '' (allowed) or the reason in plain words.
    The engine uses them where it sends a token, a key or the install's own credential; a value one of them refuses is left
    out of the run and said (a warning), never the end of the run. The web app checks the same rules when a person saves a
    setting (pro-management/src/SI.Management.Web/Settings/OutboundHostPolicy.cs).

      Test-SIAzureSqlHost            the SQL server the engine sends its Azure SQL access token to: an Azure SQL host
      Test-SITelemetryEndpointHost   the uplink the install key goes to: https, invardia.com or a subdomain of it
      Test-SIHttpsSameOrigin         a connector's request or next page: https, the same host and port as its own base address
      Test-SINextPage                the address of a Microsoft list's next page: https and the host that was asked
      Test-SITokenHost               the address an Azure / Graph / Log Analytics token is sent to: a host of that service
      Resolve-SISentOnUrl            where a connector's request may go when the server sends it on: the same server, a read
      Test-SISqlDatabaseName         a database name, never a connection-string fragment
      New-SISqlConnectionString      the Azure SQL connection string, built (never formatted) from the server and database

    Strict-mode safe; PS 5.1 and 7.
#>

function Get-SIAzureSqlHostSuffixes { @('.database.windows.net', '.database.usgovcloudapi.net', '.database.chinacloudapi.cn', '.database.cloudapi.de') }

function Get-SISqlServerHostName {
    <# PURE. 'tcp:<host>,<port>' / '<host>,<port>' / '<host>' -> '<host>' (lower case). #>
    param([AllowEmptyString()][string]$Server = '')
    $h = "$Server".Trim()
    if ($h.StartsWith('tcp:', [StringComparison]::OrdinalIgnoreCase)) { $h = $h.Substring(4) }
    $c = $h.IndexOf(','); if ($c -ge 0) { $h = $h.Substring(0, $c) }
    $h.Trim().ToLowerInvariant()
}

function Test-SIAzureSqlHost {
    <# PURE. '' = -Server is an Azure SQL server (public or sovereign cloud) the engine's SQL access token may go to. #>
    param([AllowEmptyString()][string]$Server = '')
    $h = Get-SISqlServerHostName -Server $Server
    if (-not $h) { return 'no SQL server is named' }
    if ($h -notmatch '^[a-z0-9.-]+$') { return ("'{0}' is not a SQL server name" -f "$Server".Trim()) }
    foreach ($s in (Get-SIAzureSqlHostSuffixes)) { if ($h.EndsWith($s) -and $h.Length -gt $s.Length) { return '' } }
    ("'{0}' is not an Azure SQL server (<name>.database.windows.net)" -f $h)
}

function Test-SISqlDatabaseName {
    <# PURE. '' = -Database is a database name (1-128 characters, no ; = quote bracket brace or control character). #>
    param([AllowEmptyString()][string]$Database = '')
    $d = "$Database".Trim()
    if (-not $d) { return 'no database is named' }
    if ($d.Length -gt 128 -or $d -match '[;=''"\[\]{}\x00-\x1f]') { return ("'{0}' is not a database name" -f $d) }
    ''
}

function New-SISqlConnectionString {
    <#
        PURE. The connection string for an Azure SQL database with an Entra token: built with SqlConnectionStringBuilder, so a
        server or database value is always ONE value (a ';' in it can never add a keyword). Encrypted, the certificate checked.
    #>
    param([Parameter(Mandatory)][string]$Server, [Parameter(Mandatory)][string]$Database, [int]$ConnectTimeoutSec = 30)
    $csb = New-Object System.Data.SqlClient.SqlConnectionStringBuilder
    $csb['Data Source'] = ('tcp:{0},1433' -f (Get-SISqlServerHostName -Server $Server))
    $csb['Initial Catalog'] = "$Database".Trim()
    $csb['Encrypt'] = $true; $csb['TrustServerCertificate'] = $false; $csb['Connect Timeout'] = $ConnectTimeoutSec
    $csb.ConnectionString
}

function Test-SITelemetryEndpointHost {
    <# PURE. '' = -Endpoint is Invardia's own https address (invardia.com or a subdomain) -- the only place the install key goes. #>
    param([AllowEmptyString()][string]$Endpoint = '')
    $e = "$Endpoint".Trim()
    if (-not $e) { return 'no endpoint is set' }
    $u = $null
    if (-not [Uri]::TryCreate($e, [UriKind]::Absolute, [ref]$u)) { return ("'{0}' is not an address" -f $e) }
    if ($u.Scheme -ne 'https') { return ("'{0}' is not https" -f $e) }
    if ($u.UserInfo) { return ("'{0}' carries a user name" -f $u.Host) }
    $h = $u.Host.ToLowerInvariant()
    if ($h -eq 'invardia.com' -or $h.EndsWith('.invardia.com')) { return '' }
    ("'{0}' is not an Invardia address" -f $u.Host)
}

function Test-SINextPage {
    <#
        PURE. '' = -Next, the address of a list's next page as the service named it, is https at the host of -Asked (the first
        request). The port is not compared: Azure may name another one of its own host (a connector's own check,
        Test-SIHttpsSameOrigin, compares it). Azure Resource Manager is one service under its own name and those of its regions
        (<region>.management.azure.com): a list may go on in a region. Defender for Endpoint has two names, exactly these: a list
        may go on from one to the other.
        Else the reason: the caller asks nothing there and says the list was NOT read whole.
    #>
    param([AllowEmptyString()][string]$Next = '', [AllowEmptyString()][string]$Asked = '')
    $n = $null; $a = $null
    if (-not [Uri]::TryCreate("$Asked".Trim(), [UriKind]::Absolute, [ref]$a) -or $a.Scheme -ne 'https') { return 'the list could not be read whole: the address it was asked at is not https' }
    if (-not [Uri]::TryCreate("$Next".Trim(), [UriKind]::Absolute, [ref]$n)) { return 'the list could not be read whole: its next part has no usable address' }
    $same = [string]::Equals($n.Host, $a.Host, [StringComparison]::OrdinalIgnoreCase)
    if (-not $same) { $azure = '(?i)\A([a-z0-9-]+\.)*management\.azure\.com\z'; $same = $n.Host -match $azure -and $a.Host -match $azure }
    if (-not $same) { $defender = @('api.securitycenter.microsoft.com', 'api.security.microsoft.com'); $same = $defender -contains $n.Host -and $defender -contains $a.Host }
    if ($n.Scheme -ne 'https' -or $n.UserInfo -or -not $same) {
        return ('the list could not be read whole: its next part is at another address ({0}://{1}), and the sign-in goes only to https://{2}' -f $n.Scheme, $n.Host, $a.Host)
    }
    ''
}

function Test-SITokenHost {
    <#
        PURE. '' = -Uri is https at a host of the service the token of -Resource is for (any port), so the token may go there. Else
        the reason: nothing is sent. Every shared client asks this before it takes a token, so a caller that passes the full
        address of a next page is covered. A -Resource this list does not know is refused.
    #>
    param([AllowEmptyString()][string]$Resource = '', [AllowEmptyString()][string]$Uri = '')
    $r = ("$Resource".Trim() -replace '^https://', '').TrimEnd('/').ToLowerInvariant() -replace '/\.default$', ''
    # an exact host, or (with a dot in front) a part of the service: one vault, one storage account, one collection endpoint
    $may = switch ($r) {
        'management.azure.com'   { 'management.azure.com' }
        'graph.microsoft.com'    { 'graph.microsoft.com' }
        'api.loganalytics.io'    { 'api.loganalytics.io' }
        'vault.azure.net'        { '.vault.azure.net' }
        'storage.azure.com'      { '.core.windows.net' }
        'monitor.azure.com'      { '.monitor.azure.com' }
        'outlook.office365.com'  { 'outlook.office365.com' }
        default                  { '' }
    }
    if (-not $may) { return ("could not be read: no address is known for the sign-in '{0}'" -f $r) }
    $u = $null
    if (-not [Uri]::TryCreate("$Uri".Trim(), [UriKind]::Absolute, [ref]$u)) { return ('could not be read: the address is not usable, and the sign-in goes only to https://{0}' -f $may.TrimStart('.')) }
    $h = $u.Host.ToLowerInvariant()
    $region = $may -eq 'management.azure.com' -and $h.EndsWith('.management.azure.com')   # Azure answers with a region's own name too
    if ($u.Scheme -eq 'https' -and -not $u.UserInfo -and ($h -eq $may -or $region -or ($may.StartsWith('.') -and $h.EndsWith($may)))) { return '' }
    'could not be read: {0}://{1} is another address, and the sign-in goes only to https://{2}' -f $u.Scheme, $u.Host, $may.TrimStart('.')
}

function Test-SIHttpsSameOrigin {
    <# PURE. '' = -Url is https with the same host and port as -BaseUrl (which must be https itself). #>
    param([AllowEmptyString()][string]$Url = '', [AllowEmptyString()][string]$BaseUrl = '')
    $b = $null; $u = $null
    if (-not [Uri]::TryCreate("$BaseUrl".Trim(), [UriKind]::Absolute, [ref]$b) -or $b.Scheme -ne 'https') { return 'the connector''s base address is not an https address' }
    if (-not [Uri]::TryCreate("$Url".Trim(), [UriKind]::Absolute, [ref]$u)) { return ("'{0}' is not an address" -f $Url) }
    if ($u.Scheme -ne 'https') { return ("'{0}' is not https" -f $u.GetLeftPart([UriPartial]::Authority)) }
    if ($u.UserInfo) { return ("'{0}' carries a user name" -f $u.Host) }
    if (-not [string]::Equals($u.Host, $b.Host, [StringComparison]::OrdinalIgnoreCase) -or $u.Port -ne $b.Port) {
        return ("'{0}' is not the connector's own host ({1})" -f $u.Authority, $b.Authority)
    }
    ''
}

function Resolve-SISentOnUrl {
    <#
        PURE. A connector's server answered -Url with "go to -Location" (301, 302, 303, 307, 308). @{ Url; Why }: Url = where the
        request may go next, only for a read and only on the same server (Test-SIHttpsSameOrigin); else '' and Why, for the user.
        No connector lets the web client go on by itself: the sign-in would go along.
    #>
    param([Parameter(Mandatory)][string]$Method, [Parameter(Mandatory)][string]$Url, [AllowNull()][AllowEmptyString()][string]$Location = '')
    $from = [Uri]$Url; $to = $null
    if (-not "$Location".Trim() -or -not [Uri]::TryCreate($from, "$Location".Trim(), [ref]$to)) {
        return @{ Url = ''; Why = ("{0} sends the request on without a usable address. Nothing more was sent; check the address of the connector" -f $from.Authority) }
    }
    if (Test-SIHttpsSameOrigin -Url $to.AbsoluteUri -BaseUrl $Url) {
        return @{ Url = ''; Why = ("{0} sends the request on to another address, {1}://{2}. Nothing was sent there; if that is the right server, put it in as the address of the connector" -f $from.Authority, $to.Scheme, $to.Authority) }
    }
    if (@('GET', 'HEAD') -notcontains $Method.ToUpperInvariant()) {
        return @{ Url = ''; Why = ("{0} sends the request on to another page of its own ({1}), and data is not sent on. Check the address of the connector" -f $from.Authority, $to.AbsolutePath) }
    }
    @{ Url = $to.AbsoluteUri; Why = '' }
}
