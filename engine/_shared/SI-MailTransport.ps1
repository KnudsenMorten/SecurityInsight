#Requires -Version 5.1
<#
    SECURITYINSIGHT -- THE ONE MAIL TRANSPORT (MAIL-1). Every mail SecurityInsight sends goes through Send-SIMail:
    the Risk Analysis report, the guard mails (Send-SIGuardMailDefault), the close-loop, exemption, sign-in, governance,
    department and task-digest mails (Send-SICloseLoopMail) and the updater's licence mail. tests\pester\
    SIv3-MailTransport.Tests.ps1 fails when any other file talks SMTP itself.

    SI_Mail_Mode (the setting; install parameter mailMode):
      sharedMailbox  Microsoft Graph app-only: POST /v1.0/users/{SI_Mail_From}/sendMail, as SecurityInsight's OWN
                     identity (the job's managed identity in a container). The recommended mode for every new install.
                     The send right is Exchange Online's 'Application Mail.Send' role scoped to that one mailbox (RBAC
                     for Applications) -- and SecurityInsight REFUSES to send until it has verified the restriction
                     (Get-SIMailRestriction), saying why.
      smtp           your own relay (anonymous, or signed in; the password from Key Vault) -- RA-Mail.ps1's transports.
      none           no mail.
      not set        smtp when SmtpServer is set (an existing install keeps working on upgrade), else none.
    SI_Mail_From      the shared mailbox; also the From for smtp (wins over SMTPFrom / MailFrom / SMTPUser).
    SI_Mail_ProbeMailbox  a mailbox OUTSIDE the scope: sending as it must be refused, which proves the restriction.

    Attachments with sharedMailbox: Graph takes an attachment inline in sendMail only up to ~3 MB (the whole request
    at most 4 MB). A larger one would need an upload session, which needs Mail.ReadWrite on the mailbox -- a wider
    right than Mail.Send. So a larger attachment is NOT sent: the mail goes without it and says where the file is
    (the workbook stays on disk / in the export storage) -- the same trade the SMTP size guard makes.

    PS 5.1 safe. No modules. Every network call goes through a seam (-Http, -TokenProvider) so the tests run offline.
#>

# NO Set-StrictMode here -- it leaks into the caller's scope.

$script:SIMailTransportRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
# MAIL-2 / #573: the one mail layout -- Send-SIMail formats every body with it (Format-SIMailBody)
if (-not (Get-Command -Name Format-SIMailBody -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-MailLayout.ps1')) }
# #574: the mail PDF -- Send-SIMail attaches one to every mail that reports something (New-SIMailPdf)
if (-not (Get-Command -Name New-SIMailPdf -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-MailPdf.ps1')) }
# #710: the line under a mail's summary that links the install's page in the Invardia portal (Add-SIInvardiaPortalLink)
if (-not (Get-Command -Name Add-SIInvardiaPortalLink -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-InvardiaPortalLink.ps1')) }
# #1211 MAIL-ENV: the environment's handle + kind (Invardia's, kept by the heartbeat) and the tenant line of every mail
if (-not (Get-Command -Name Get-SIMailEnvIdentity -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-MailEnvironment.ps1')) }
# DATA-SI3-034: the install's recorded edition (the header's PRO / COMMUNITY), one seam
if (-not (Get-Command -Name Get-SIRecordedEdition -ErrorAction SilentlyContinue)) { . ([System.IO.Path]::Combine($PSScriptRoot, 'SI-InstallEdition.ps1')) }
$script:SIMailGraphInlineMaxMb = 3
$script:SIMailRestrictionCache = @{}
$script:SIMailAllowedStates = @('verified', 'legacy-policy')

function Get-SIMailSetting {
    param([Parameter(Mandatory)][string]$Name, [System.Collections.IDictionary]$Globals)
    if ($Globals) { if ($Globals.Contains($Name)) { return $Globals[$Name] }; return $null }
    Get-Variable -Name $Name -Scope Global -ValueOnly -ErrorAction SilentlyContinue
}

function ConvertTo-SIMailFlag {
    param($Value, [bool]$Default = $false)
    if ($null -eq $Value) { return $Default }
    if ($Value -is [bool]) { return $Value }
    $s = "$Value".Trim()
    if (-not $s) { return $Default }
    switch -Regex ($s) { '^(?i)(1|true|yes|on|\$true)$' { return $true } '^(?i)(0|false|no|off|\$false)$' { return $false } }
    $Default
}

function Resolve-SIMailMode {
    <#
        PURE. The mail mode from SI_Mail_Mode and, when it is not set, from SmtpServer (an existing install).
        Returns @{ Mode = none | smtp | sharedMailbox; Source = setting | legacy-smtp | default; Problem }.
    #>
    param([AllowNull()]$Value, [AllowNull()][string]$SmtpServer)
    $v = if ($null -eq $Value) { '' } else { "$Value".Trim() }
    if ($v) {
        switch -Regex ($v) {
            '^(?i)(sharedmailbox|shared|graph|sharedmailbox365|o365)$' { return [pscustomobject]@{ Mode = 'sharedMailbox'; Source = 'setting'; Problem = $null } }
            '^(?i)smtp$'                                               { return [pscustomobject]@{ Mode = 'smtp'; Source = 'setting'; Problem = $null } }
            '^(?i)(none|off|disabled)$'                                { return [pscustomobject]@{ Mode = 'none'; Source = 'setting'; Problem = $null } }
        }
        return [pscustomobject]@{ Mode = 'none'; Source = 'setting'; Problem = ("SI_Mail_Mode '{0}' is not one of none, smtp, sharedMailbox" -f $v) }
    }
    if ("$SmtpServer".Trim()) { return [pscustomobject]@{ Mode = 'smtp'; Source = 'legacy-smtp'; Problem = $null } }
    [pscustomobject]@{ Mode = 'none'; Source = 'default'; Problem = $null }
}

function Resolve-SIInstallMailMode {
    <#
        PURE. The install parameter: mailMode (sharedMailbox | smtp | none), else the older bool 'mail' (true = smtp,
        false = none), else sharedMailbox (the default for a new install). Returns the mode.
    #>
    param([System.Collections.IDictionary]$Values)
    $m = if ($Values -and $Values.Contains('mailMode')) { "$($Values['mailMode'])".Trim() } else { '' }
    if ($m) { return (Resolve-SIMailMode -Value $m).Mode }
    if ($Values -and $Values.Contains('mail') -and $null -ne $Values['mail']) { if (ConvertTo-SIMailFlag $Values['mail']) { return 'smtp' } else { return 'none' } }
    'sharedMailbox'
}

function Test-SIMailAddress { param([string]$Value) "$Value".Trim() -match '^[^@\s]+@[^@\s]+\.[^@\s]+$' }

function Get-SIMailEnvironment {
    <#
        PURE (reads -Globals, else the live settings; the VERSION file). WHICH environment a mail comes from -- every mail
        names it in its subject and footer (MAIL-1; owner: "i cannot see which tenant it is wrong"). Never "this tenant".
          Name     SIWeb_EnvironmentName (the web app header's name; Pro runs read it from the web app's settings), else
                   SI_EnvironmentName, else the tenant's name (SIWeb_TenantName / SI_TenantDomain /
                   TenantNameOrganization), else '' -- never an id (a GUID or the install id)
          Display  '<Name> (ring <n>, PRO|COMMUNITY)' -- as the web app's header shows it; the footer and the PDF carry it,
                   the SUBJECT carries the Name only (MAIL-3, #653: Get-SIMailSubject)
          Tenant   SIWeb_TenantName / SI_TenantDomain / TenantNameOrganization / TenantShort, and the tenant id
          Version  SecurityInsight's version; WebUrl  SIWeb_PublicBaseUrl
          InvardiaEnvironmentId  #710: the install's environment in the Invardia portal (SI_InstallRingFacts
                   .InvardiaEnvironment, recorded from Invardia's answer), '' when not known
          Handle / Kind / EnvDisplayName  #1211 MAIL-ENV: Invardia's handle, kind and display name as the heartbeat kept
                   them (Get-SIMailInvardiaRecord; -Globals: only -Globals['SI_MailInvardiaEnvironment']), '' when none is
                   kept; Invardia's tenant id / display name fill a tenant id / name the settings do not have
    #>
    param([System.Collections.IDictionary]$Globals)
    Initialize-SIMailTransportState
    $g = { param($n) $v = Get-SIMailSetting -Name $n -Globals $Globals; if ($null -eq $v) { '' } else { "$v".Trim() } }
    $first = { param([string[]]$names) foreach ($n in $names) { $v = & $g $n; if ($v) { return $v } }; '' }
    # a subject never shows an id (support: "it shows tenant id" -- the install id GUID stood where the name belongs): the
    # environment's name, else the tenant's name / primary domain; with neither, no name (the subject then has no
    # bracket, the footer says "your SecurityInsight"). A value that is only an id (a GUID, an inv-... id) is never a name.
    $isId = { param([string]$s) $s -match '^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$' -or $s -eq (& $g 'SI_InstallId') }
    $name = ''
    foreach ($n in @('SIWeb_EnvironmentName', 'SI_EnvironmentName', 'SIWeb_TenantName', 'SI_TenantDomain', 'TenantNameOrganization')) {
        $v = & $g $n; if ($v -and -not (& $isId $v)) { $name = $v; break }
    }
    $ring = & $g 'SI_UpdateRing'
    # DATA-SI3-034: the RECORDED edition (never "a database is configured": every install has one); no record yet -> the
    # licence -- for the live settings only: given -Globals (a settings table) this stays pure and reads no licence (Community)
    $edition = (Resolve-SIEditionOrDefault -Recorded (Get-SIRecordedEdition -Globals $Globals) -Default { if ($Globals) { 'community' } else { Get-SILicenceEditionName } }).ToUpperInvariant()
    $inside = @(@($(if ("$ring" -match '^\d$') { 'ring ' + $ring }), $edition) | Where-Object { $_ }) -join ', '
    # #449: a name that already says it -- "Internal (ring 1, PRO)" on ring 1 -- is shown as it is: never "... (PRO)" twice
    $display = if ($name -match '\([^()]*\)\s*$') { $name.Trim() } else { '{0} ({1})' -f $(if ($name) { $name } else { 'your SecurityInsight' }), $inside }
    $tid = & $first @('SI_SPN_TenantId', 'SpnTenantId', 'AzureTenantId', 'HighPriv_Modern_TenantID', 'TenantId')
    $tname = & $first @('SIWeb_TenantName', 'SI_TenantDomain', 'TenantNameOrganization', 'TenantShort')
    $ver = & $g 'SI_Version'
    if (-not $ver) { try { $vf = [IO.Path]::Combine($script:SIMailTransportRoot, 'VERSION'); if (Test-Path -LiteralPath $vf) { $ver = ([IO.File]::ReadAllText($vf)).Trim() } } catch { } }
    $web = (& $g 'SIWeb_PublicBaseUrl').TrimEnd('/')
    $envId = ''
    try { if (Get-Command -Name Get-SIInvardiaEnvironmentIdKnown -ErrorAction SilentlyContinue) { $envId = Get-SIInvardiaEnvironmentIdKnown -Facts (Get-SIMailSetting -Name 'SI_InstallRingFacts' -Globals $Globals) } } catch { $envId = '' }
    # #1211 MAIL-ENV: Invardia's handle, kind and display name (the heartbeat keeps the last good answer; never called from
    # here). None kept (a Community install without the install key, or not read yet) = the configured name above.
    $inv = $null
    try { if (Get-Command -Name Get-SIMailInvardiaRecord -ErrorAction SilentlyContinue) { $inv = Get-SIMailInvardiaRecord -Globals $Globals } } catch { $inv = $null }
    $handle = ''; $kind = ''; $envDisplay = ''
    if ($inv) {
        $handle = [string]$inv.Handle; $kind = [string]$inv.Kind
        $envDisplay = if ($inv.DisplayName) { [string]$inv.DisplayName } else { [string]$inv.Name }
        if (-not $tid -and $inv.TenantId) { $tid = [string]$inv.TenantId }
        if (-not $tname -and $envDisplay) { $tname = $envDisplay }
    }
    [pscustomobject]@{ Name = $name; Display = $display; Ring = "$ring"; Edition = $edition; TenantName = $tname; TenantId = $tid
                       Solution = 'SecurityInsight'; Version = $ver; WebUrl = $(if ($web -match '^https://') { $web } else { '' }); InvardiaEnvironmentId = $envId
                       Handle = $handle; Kind = $kind; EnvDisplayName = $envDisplay }
}

# MAIL-3 (#653): one subject format for every mail SecurityInsight sends
$script:SIMailProduct = 'SecurityInsight'
$script:SIMailSubjectMax = 120
$script:SIMailSubjectEnvMax = 48

# THE TRANSPORT'S OWN VALUES, also when this file was loaded in another scope than the function that runs (live 2026-11-01:
# the close-loop mail's technical review threw "Substring ... length (-3)" -- $script:SIMailSubjectEnvMax was empty where
# Get-SIMailSubjectEnvironment ran). Every function that reads them calls this first; a value already set is kept.
function Initialize-SIMailTransportState {
    if ($null -eq $script:SIMailTransportRoot) { $script:SIMailTransportRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot) }
    if ($null -eq $script:SIMailGraphInlineMaxMb) { $script:SIMailGraphInlineMaxMb = 3 }
    if ($null -eq $script:SIMailRestrictionCache) { $script:SIMailRestrictionCache = @{} }
    if ($null -eq $script:SIMailAllowedStates) { $script:SIMailAllowedStates = @('verified', 'legacy-policy') }
    if ($null -eq $script:SIMailProduct) { $script:SIMailProduct = 'SecurityInsight' }
    if ($null -eq $script:SIMailSubjectMax) { $script:SIMailSubjectMax = 120 }
    if ($null -eq $script:SIMailSubjectEnvMax) { $script:SIMailSubjectEnvMax = 48 }
    if ($null -eq $script:SIMailBusyUntil) { $script:SIMailBusyUntil = [datetime]::MinValue }   # Microsoft Graph asked to wait and did not take a mail: until then one try per mail
    if ($null -eq $script:SIMailForwardSentinels) { $script:SIMailForwardSentinels = @('false', 'none', 'n/a', 'na', 'null', 'nil', 'no', '0', '-', '--', 'empty') }
}

function ConvertTo-SIMailSeverityWord {
    <# PURE. The subject's severity word from a -Severity value: 'Failed' | 'Warning' | 'Action needed' | '' (none). #>
    param([AllowNull()][AllowEmptyString()][string]$Severity)
    switch -Regex ("$Severity".Trim()) {
        '^(?i)fail(ed|ure)?$'            { return 'Failed' }
        '^(?i)warn(ing)?$'               { return 'Warning' }
        '^(?i)action[\s_-]*(needed)?$'   { return 'Action needed' }
    }
    ''
}

function Get-SIMailSubjectEnvironment {
    <#
        PURE. The environment as the subject names it: the NAME the web app's header shows (Get-SIMailEnvironment .Name),
        never the ring or the edition (the owner: only the name; they stay in the footer). A name that carries them itself
        ('Internal (ring 1, PRO)') loses that part here; brackets are taken out (they would break the format).
    #>
    param($Environment)
    Initialize-SIMailTransportState
    if (-not $Environment) { return '' }
    $n = "$($Environment.Name)".Trim()
    if (-not $n -and -not $Environment.PSObject.Properties['Name']) { $n = "$($Environment.Display)".Trim() }
    # never an id in a subject (a GUID-shaped name, from an older setting or caller)
    if ($n -match '^\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?$') { $n = '' }
    $n = ($n -replace '(?i)\s*\([^()]*\b(ring\s*\d|pro|community)\b[^()]*\)\s*$', '').Trim()
    $n = ($n -replace '[\[\]]', '').Trim()
    if ($n.Length -gt $script:SIMailSubjectEnvMax) { $n = $n.Substring(0, $script:SIMailSubjectEnvMax - 3).TrimEnd() + '...' }
    $n
}

function Get-SIMailSubject {
    <#
        PURE. THE ONE PLACE that builds a mail's whole subject (MAIL-3, #653):
            [<KIND>] <handle>[ (<display name>)] - <severity word: if relevant><what happened> [<ticket if any>] [SecurityInsight]
        - #1211 MAIL-ENV  Invardia's kind tag + handle (+ the display name only when it says more), Get-SIMailEnvIdentity;
                          without Invardia's handle: '<the web app header's name> - ' (no ring, no edition); none = no prefix
        - severity word   -Severity (Failed | Warning | ActionNeeded), else a leading 'Failed:' / 'Warning:' /
                          'Action needed:' the sender wrote itself; none for reports, digests and information mails
        - <what happened> the sender's text, with a leading product name taken out ('SecurityInsight <middle dot> ',
                          'SecurityInsight -- ', 'SecurityInsight: ', 'Security Insights | ' ...): the product is named once,
                          at the end. Mails the web app queued in SQL come through here too, so a row queued by an older
                          web app is put right as it is sent.
        - at most -MaxLength (120) characters: ONLY <what happened> is shortened, with '...'; the brackets, the severity
          word and the ticket are always kept.
        - idempotent: a subject already in the format is returned as it is (never wrapped twice).
    #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Subject, $Environment,
          [AllowNull()][AllowEmptyString()][string]$Severity, [AllowNull()][AllowEmptyString()][string]$Ticket, [int]$MaxLength = 0)
    Initialize-SIMailTransportState
    if ($MaxLength -le 0) { $MaxLength = $script:SIMailSubjectMax }
    $product = ' [' + $script:SIMailProduct + ']'
    # #1211 MAIL-ENV: '[<KIND>] <handle>[ (<display name>)] - ' (Get-SIMailEnvIdentity); without Invardia's handle the
    # configured name stands in its place ('Contoso - ')
    $name = Get-SIMailSubjectEnvironment -Environment $Environment
    $prefix = (Get-SIMailEnvIdentity -Environment $Environment).Prefix
    $word = ConvertTo-SIMailSeverityWord $Severity
    $t = "$Ticket".Trim().Trim('[', ']').Trim()
    $s = ([string]$Subject -replace '[\r\n\t]+', ' ').Trim()
    # already in the format: never wrapped twice
    if ($s.EndsWith($product) -and $s.Length -le $MaxLength -and (-not $prefix -or $s.StartsWith($prefix)) -and
        (-not $word -or $s.StartsWith($prefix + $word + ':')) -and (-not $t -or $s.Contains('[' + $t + ']'))) { return $s }
    # take the subject apart: product, environment (also the older '[<Name> (ring n, PRO)] ' one), ticket
    if ($s.EndsWith($product)) { $s = $s.Substring(0, $s.Length - $product.Length).TrimEnd() }
    $old = if ($Environment) { "$($Environment.Display)".Trim() } else { '' }
    if ($prefix -and $s.StartsWith($prefix)) { $s = $s.Substring($prefix.Length).TrimStart() }
    elseif ($old -and $s.StartsWith('[' + $old + '] ')) { $s = $s.Substring($old.Length + 3).TrimStart() }
    elseif ($name -and $s.StartsWith('[' + $name + '] ')) { $s = $s.Substring($name.Length + 3).TrimStart() }   # the MAIL-3 '[<Name>] ' a row queued earlier carries
    if ($t -and $s.EndsWith('[' + $t + ']')) { $s = $s.Substring(0, $s.Length - $t.Length - 2).TrimEnd() }
    # the product is named once, at the end (separators: middle dot, bar, colon, hyphen(s), en / em dash -- written as
    # [char] so this file stays plain ASCII)
    $dot = [string][char]0x00B7; $en = [string][char]0x2013; $em = [string][char]0x2014
    $s = $s -replace ('^(?i)Security\s?Insights?(\s+Pro)?\s*(' + $dot + '|\||:|-{1,2}|' + $en + '|' + $em + ')\s*'), ''
    $s = $s -replace '^(?i)SecurityInsight\s+(?=test mail$)', ''
    # a severity word the sender wrote first
    $m = [regex]::Match($s, ('^(?i)(Failed|Warning|Action needed)\s*(:|-{1,2}|' + $en + ')\s*'))
    if ($m.Success) { if (-not $word) { $word = ConvertTo-SIMailSeverityWord $m.Groups[1].Value }; $s = $s.Substring($m.Length) }
    $s = $s.Trim()
    if (-not $s) { $s = 'Notification' }
    $s = $s.Substring(0, 1).ToUpperInvariant() + $s.Substring(1)
    $sev = if ($word) { $word + ': ' } else { '' }
    $tail = $(if ($t) { ' [' + $t + ']' } else { '' }) + $product
    $room = $MaxLength - $prefix.Length - $sev.Length - $tail.Length
    if ($s.Length -gt $room) { $keep = [Math]::Max(1, $room - 3); $s = $s.Substring(0, [Math]::Min($keep, $s.Length)).TrimEnd() + '...' }
    $prefix + $sev + $s + $tail
}

function Get-SIMailFooterHtml {
    <# PURE. The footer every mail carries: environment, tenant name + id, solution + version, the web app's link. #>
    param([Parameter(Mandatory)]$Environment)
    $e = { param($s) [System.Net.WebUtility]::HtmlEncode([string]$s) }
    $tenant = if ($Environment.TenantName -and $Environment.TenantId) { '{0} ({1})' -f $Environment.TenantName, $Environment.TenantId }
              elseif ($Environment.TenantId) { $Environment.TenantId } elseif ($Environment.TenantName) { $Environment.TenantName } else { 'not recorded' }
    $parts = @(
        ('Environment: <b>{0}</b>' -f (& $e $Environment.Display))
        ('Tenant: {0}' -f (& $e $tenant))
        ('{0}{1}' -f (& $e $Environment.Solution), $(if ($Environment.Version) { ' v' + (& $e $Environment.Version) } else { '' }))
    )
    if ($Environment.WebUrl) { $parts += ('<a href="{0}" style="color:#2c5a8e;">{0}</a>' -f (& $e $Environment.WebUrl)) }
    '<div data-si-mail-footer style="margin-top:16px;padding:8px 12px;border-top:1px solid #e0e6ed;font-family:Segoe UI,Arial,sans-serif;font-size:11px;color:#5a6a7a;">' + ($parts -join ' &middot; ') + '</div>'
}

function Add-SIMailFooter {
    <# PURE. The footer, inside </body> when the mail is a full HTML document, else at the end. Added once. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$BodyHtml, [Parameter(Mandatory)]$Environment)
    if ($BodyHtml -match 'data-si-mail-footer') { return $BodyHtml }
    $f = Get-SIMailFooterHtml -Environment $Environment
    $i = $BodyHtml.LastIndexOf('</body>', [StringComparison]::OrdinalIgnoreCase)
    if ($i -ge 0) { return $BodyHtml.Substring(0, $i) + $f + $BodyHtml.Substring($i) }
    $BodyHtml + $f
}

function Add-SIMailSourceNote {
    <# PURE. The source note(s) -- "Endpoint data is from ... The last read did not finish, so SecurityInsight keeps the last good data." --
       as one paragraph at the end of the mail's body (inside </body> when it is a full HTML document; the footer follows).
       Added once; no notes = the body unchanged. The text is encoded here. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$BodyHtml, [AllowEmptyCollection()][string[]]$Notes = @())
    $lines = @($Notes | Where-Object { "$_".Trim() })
    if (-not $lines.Count -or $BodyHtml -match 'data-si-source-note') { return $BodyHtml }
    $enc = @($lines | ForEach-Object { [System.Net.WebUtility]::HtmlEncode([string]$_) }) -join '<br>'
    $p = '<p data-si-source-note="1" style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;line-height:1.5;color:#8a4b00;background:#fff4e0;border-left:4px solid #d98a00;padding:8px 12px;margin:12px 24px;">' + $enc + '</p>'
    $i = $BodyHtml.LastIndexOf('</body>', [StringComparison]::OrdinalIgnoreCase)
    if ($i -ge 0) { return $BodyHtml.Substring(0, $i) + $p + $BodyHtml.Substring($i) }
    $BodyHtml + $p
}

function Add-SIMailNotAttachedNote {
    <# PURE. The files that did not come with the mail, as one paragraph at the end of its body, so the reader knows what is
       missing and why. -Dropped = Get-SIMailAttachmentPlan's; none = the body unchanged. #>
    param([Parameter(Mandatory)][AllowEmptyString()][string]$BodyHtml, [AllowEmptyCollection()][object[]]$Dropped = @())
    $says = @(foreach ($g in @(@{ Read = $true; Text = 'Not attached, because the mail would be too large: ' }, @{ Read = $false; Text = 'Not attached, because the file could not be read: ' })) {
        $n = @($Dropped | Where-Object { $_ -and [bool]$_.Read -eq $g.Read } | ForEach-Object { Split-Path ([string]$_.Path) -Leaf })
        if ($n.Count) { [System.Net.WebUtility]::HtmlEncode($g.Text + ($n -join ', ')) }
    })
    if (-not $says.Count) { return $BodyHtml }
    $p = '<p data-si-not-attached="1" style="font-family:Segoe UI,Arial,sans-serif;font-size:13px;line-height:1.5;color:#8a4b00;background:#fff4e0;border-left:4px solid #d98a00;padding:8px 12px;margin:12px 24px;">' + ($says -join '<br>') + '</p>'
    $i = $BodyHtml.LastIndexOf('</body>', [StringComparison]::OrdinalIgnoreCase)
    if ($i -ge 0) { return $BodyHtml.Substring(0, $i) + $p + $BodyHtml.Substring($i) }
    $BodyHtml + $p
}

function Get-SIMailSettings {    <#
        PURE (reads -Globals, else the live $global: settings). Everything a sender needs, for either mode:
        @{ Mode; ModeSource; Off; From; SharedMailbox; ProbeMailbox; Server; Port; UseSsl; From; Anonymous; User; Password;
           Problems }. Off = mail is switched off on purpose (SI_Mail_Mode = none): nothing is sent and that is not a
        failure. A mode that is not set up has Problems (said, never guessed).
        Kept property-compatible with the older relay object (Get-SIGuardSmtp / Get-SICloseLoopMailSmtp return it).
    #>
    param([System.Collections.IDictionary]$Globals)
    Initialize-SIMailTransportState
    $g = { param($n) Get-SIMailSetting -Name $n -Globals $Globals }
    $problems = New-Object System.Collections.Generic.List[string]
    $server = "$(& $g 'SmtpServer')".Trim()
    $mode = Resolve-SIMailMode -Value (& $g 'SI_Mail_Mode') -SmtpServer $server
    if ($mode.Problem) { $problems.Add($mode.Problem) }
    $useSsl = ConvertTo-SIMailFlag (& $g 'SMTP_UseSSL')
    $portRaw = "$(& $g 'SMTPPort')".Trim()
    $port = if ($portRaw -match '^\d+$') { [int]$portRaw } elseif ($useSsl) { 587 } else { 25 }
    $mailFrom = "$(& $g 'SI_Mail_From')".Trim()
    $from = $mailFrom
    if (-not $from) { foreach ($n in 'SMTPFrom', 'MailFrom', 'SMTPUser') { $v = "$(& $g $n)".Trim(); if ($v) { $from = $v; break } } }
    $user = "$(& $g 'SMTPUser')".Trim()
    $passRaw = & $g 'SMTPPassword'
    $pass = if ($passRaw -is [securestring]) { (New-Object System.Management.Automation.PSCredential ('x', $passRaw)).GetNetworkCredential().Password } else { "$passRaw" }
    $cred = & $g 'SecureCredentialsSMTP'
    if ($cred -is [System.Management.Automation.PSCredential]) { $user = $cred.UserName; $pass = $cred.GetNetworkCredential().Password }
    $anonRaw = & $g 'Mail_SendAnonymous'
    $anon = ConvertTo-SIMailFlag $anonRaw
    $probe = "$(& $g 'SI_Mail_ProbeMailbox')".Trim()
    $off = $false
    switch ($mode.Mode) {
        'smtp' {
            if (-not $server) { $problems.Add('no mail server is configured (SmtpServer)') }
            if (-not $from) { $problems.Add('no sender address is configured (SI_Mail_From or SMTPFrom)') }
            if (-not $anon) {
                $explicitOff = ($null -ne $anonRaw -and "$anonRaw".Trim() -ne '')
                if (-not $user -and -not $pass -and -not $explicitOff) { $anon = $true }
                elseif (-not $user -or -not $pass) {
                    $missing = @(@(@{ n = 'SMTPUser'; v = $user }, @{ n = 'SMTPPassword'; v = $pass }) | Where-Object { -not $_.v } | ForEach-Object { $_.n }) -join ' and '
                    $problems.Add(("authenticated SMTP is configured but {0} is empty -- store the password in Key Vault (secret SI-Smtp-Password, setup\Set-SIMail.ps1 -Mode smtp) and re-run setup, or set Mail_SendAnonymous = true for an anonymous relay" -f $missing))
                }
            }
        }
        'sharedMailbox' {
            if (-not $mailFrom) { $problems.Add('no shared mailbox is configured (SI_Mail_From) -- run setup\Set-SIMail.ps1 or Settings > E-mail > Set up mail') }
            elseif (-not (Test-SIMailAddress $mailFrom)) { $problems.Add(("SI_Mail_From '{0}' is not a mail address" -f $mailFrom)) }
            $from = $mailFrom
        }
        default {
            if ($mode.Source -eq 'setting' -and -not $mode.Problem) { $off = $true }
            elseif (-not $mode.Problem) { $problems.Add('mail is not set up (no SI_Mail_Mode, and no SmtpServer) -- run setup\Set-SIMail.ps1, or Settings > E-mail > Set up mail') }
        }
    }
    $maxMb = 24
    $mm = & $g 'SI_MaxMailAttachmentMB'
    if ("$mm" -match '^\d+(\.\d+)?$' -and [double]$mm -gt 0) { $maxMb = [double]$mm }
    if ($mode.Mode -eq 'sharedMailbox') { $maxMb = [Math]::Min($maxMb, $script:SIMailGraphInlineMaxMb) }
    [pscustomobject]@{
        Mode = $mode.Mode; ModeSource = $mode.Source; Off = [bool]$off
        Server = $server; Port = $port; UseSsl = [bool]$useSsl; From = $from; Anonymous = [bool]$anon; User = $user; Password = $pass
        SharedMailbox = $(if ($mode.Mode -eq 'sharedMailbox') { $mailFrom } else { '' }); ProbeMailbox = $probe
        Attestation = "$(& $g 'SI_Mail_RestrictionAttestation')".Trim()
        MaxAttachmentMb = $maxMb
        Environment = (Get-SIMailEnvironment -Globals $Globals)
        Problems = $problems.ToArray()
    }
}

# =====================================================================================================================
# #1603 MAIL THAT IS NOT SET UP NEVER FAILS A RUN (3.1.83, live 2026-12-05/06 at a customer's dev install: the Detailed
# Risk Analysis step threw "MAIL PRE-FLIGHT FAILED ... no shared mailbox is configured", exited 1 three times, and four later
# steps were skipped). A mail setup that is missing or incomplete builds every report as normal and only SKIPS the mail,
# with ONE plain warning (what is missing, where to set it) and the catalogue code si-mail-1105 on the run's notes
# (SI_RunNoteCodes -- the run report carries it as a Reports[] item). Mail switched off on purpose (SI_Mail_Mode = none) is
# no warning. A send that is refused later (the transport) is unchanged: printed, never a crashed run.
# =====================================================================================================================
function Get-SIMailNotSetUpText {
    <# PURE. The ONE plain warning for a mail that is not sent because mail is not set up. -Missing: what is missing (the
       mail settings' Problems -- each is cut at its " -- " hint, the hint is said once here), -What: what is not mailed. #>
    param([AllowEmptyCollection()][AllowNull()][string[]]$Missing = @(), [string]$What = 'this report')
    $m = @(@($Missing) | Where-Object { "$_".Trim() } | ForEach-Object { ("$_" -split ' -- ', 2)[0].Trim().TrimEnd('.') } | Select-Object -Unique)
    $why = if ($m.Count) { $m -join '; ' } else { 'mail is not set up' }
    # the script's documentation link follows when the helper is loaded (Add-SIScriptDocLink, SIv3-ScriptDocs)
    $t = ("Mail is not set up, so {0} is not mailed this run: {1}. The reports are built as normal and are in SecurityInsight. To mail them, set up mail on Settings > E-mail + links > Set up mail, or run setup\Set-SIMail.ps1. (si-mail-1105)" -f $What, $why); if (Get-Command -Name Add-SIScriptDocLink -ErrorAction SilentlyContinue) { $t = Add-SIScriptDocLink -Text $t }; $t
}

function Resolve-SIReportMailPreflight {
    <#
        PURE. Whether a report's mail goes out, decided at the run's start from the mail settings (Get-SIMailSettings):
          -SendMail  the report's mail switch (Report_SendMail)
          -Settings  Get-SIMailSettings' answer (Off, Problems)
        Returns @{ Send; Skipped; Off; Warning }: Off = mail is switched off on purpose (said as information, no warning);
        Skipped = mail is not set up -- Send $false and Warning is the ONE plain line (Get-SIMailNotSetUpText). Never throws.
    #>
    param([bool]$SendMail, $Settings, [string]$What = 'this report')
    $r = [ordered]@{ Send = [bool]$SendMail; Skipped = $false; Off = $false; Warning = '' }
    if (-not $SendMail) { return [pscustomobject]$r }
    if ($null -eq $Settings) { $r.Send = $false; $r.Skipped = $true; $r.Warning = Get-SIMailNotSetUpText -What $What; return [pscustomobject]$r }
    if ($Settings.PSObject.Properties['Off'] -and [bool]$Settings.Off) { $r.Send = $false; $r.Off = $true; return [pscustomobject]$r }
    $p = @(@($Settings.Problems) | Where-Object { "$_".Trim() })
    if ($p.Count) { $r.Send = $false; $r.Skipped = $true; $r.Warning = Get-SIMailNotSetUpText -Missing $p -What $What }
    [pscustomobject]$r
}

function Add-SIMailNotSetUpNote {
    <# The run's catalogue note si-mail-1105 (mail is not set up; the mail was skipped, the run whole) -- once per run, in
       the run's notes (SI_RunNoteCodes), so the run report names it with its code. Never throws. #>
    param([string]$Step = 'mail', [string]$Text = 'mail is not set up, so the mail was not sent this run')
    try {
        if (-not ($global:SI_RunNoteCodes -is [System.Collections.Generic.List[object]])) { $global:SI_RunNoteCodes = New-Object System.Collections.Generic.List[object] }
        if (-not @($global:SI_RunNoteCodes | Where-Object { $_ -and [string]$_.Code -eq 'si-mail-1105' }).Count) {
            $global:SI_RunNoteCodes.Add([pscustomobject]@{ Code = 'si-mail-1105'; Text = $Text; Step = $Step })
        }
    } catch { }
}

function Get-SIMailAttachmentPlan {
    <#
        PURE (reads file sizes). Which attachments go with the mail: the encoded size (base64, ~37% more) of ALL of them
        together must stay within -MaxMb (sharedMailbox: 3 MB, Graph's inline limit; smtp: the relay budget). A file that
        does not fit is left out, largest first kept out; so is a file that is gone or cannot be read (Read = $false).
        Returns @{ Include; Dropped (@{ Path; DiskMb; EncodedMb; Read }); MaxMb }.
    #>
    param([string[]]$Paths = @(), [double]$MaxMb = 24,
          [scriptblock]$SizeOf = { param($p) try { $f = [IO.File]::OpenRead((Get-Item -LiteralPath $p -ErrorAction Stop).FullName); try { $f.Length } finally { $f.Dispose() } } catch { $null } })
    $inc = New-Object System.Collections.Generic.List[string]; $drop = New-Object System.Collections.Generic.List[object]
    $budget = $MaxMb * 1MB; $used = 0.0
    foreach ($p in @($Paths | Where-Object { "$_".Trim() })) {
        $size = & $SizeOf $p
        if ($null -eq $size) { $drop.Add([pscustomobject]@{ Path = $p; DiskMb = 0; EncodedMb = 0; Read = $false }); continue }
        $size = [double]$size; $enc = $size * 1.37
        if ($used + $enc -le $budget) { $inc.Add($p); $used += $enc }
        else { $drop.Add([pscustomobject]@{ Path = $p; DiskMb = [Math]::Round($size / 1MB, 1); EncodedMb = [Math]::Round($enc / 1MB, 1); Read = $true }) }
    }
    [pscustomobject]@{ Include = $inc.ToArray(); Dropped = $drop.ToArray(); MaxMb = $MaxMb }
}

function New-SIGraphSendMailBody {
    <#
        PURE. The Graph sendMail request: HTML body, To / Cc, importance, attachments as fileAttachment (base64), not
        saved to Sent Items. -Attachments = @(@{ Name; ContentType; Bytes }).
    #>
    param([Parameter(Mandatory)][string[]]$To, [string[]]$Cc = @(), [Parameter(Mandatory)][string]$Subject, [Parameter(Mandatory)][AllowEmptyString()][string]$BodyHtml,
          [ValidateSet('Normal', 'High', 'Low')][string]$Priority = 'Normal', [object[]]$Attachments = @(), [bool]$SaveToSentItems = $false)
    $rcp = { param($list) , @(@($list) | Where-Object { "$_".Trim() } | ForEach-Object { @{ emailAddress = @{ address = "$_".Trim() } } }) }
    $msg = [ordered]@{
        subject      = $Subject
        body         = [ordered]@{ contentType = 'HTML'; content = $BodyHtml }
        toRecipients = (& $rcp $To)
        importance   = $Priority.ToLowerInvariant()
    }
    $cc2 = & $rcp $Cc
    if (@($cc2).Count) { $msg.ccRecipients = $cc2 }
    if (@($Attachments).Count) {
        $msg.attachments = @(@($Attachments) | ForEach-Object {
            [ordered]@{ '@odata.type' = '#microsoft.graph.fileAttachment'; name = [string]$_.Name
                        contentType = $(if ($_.ContentType) { [string]$_.ContentType } else { 'application/octet-stream' })
                        contentBytes = [Convert]::ToBase64String([byte[]]$_.Bytes) } })
    }
    [ordered]@{ message = $msg; saveToSentItems = $SaveToSentItems }
}

function Get-SIMailContentType {
    param([string]$Path)
    switch -Regex ([IO.Path]::GetExtension("$Path").ToLowerInvariant()) {
        '^\.xlsx$' { 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' }
        '^\.pptx$' { 'application/vnd.openxmlformats-officedocument.presentationml.presentation' }
        '^\.csv$'  { 'text/csv' }
        '^\.json$' { 'application/json' }
        '^\.html?$' { 'text/html' }
        '^\.pdf$'  { 'application/pdf' }
        default    { 'application/octet-stream' }
    }
}

function Invoke-SIMailHttp {
    <# The default HTTP seam: POST JSON, never throws on a status code. Returns @{ StatusCode; Body; RetryAfter } (the seconds
       Microsoft asked to wait before a new try, $null when it did not say). #>
    param([Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)][string]$Token, [Parameter(Mandatory)]$Body, [int]$TimeoutSec = 120)
    Add-Type -AssemblyName System.Net.Http -ErrorAction SilentlyContinue
    $client = New-Object System.Net.Http.HttpClient
    try {
        $client.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
        $req = New-Object System.Net.Http.HttpRequestMessage([System.Net.Http.HttpMethod]::Post, $Uri)
        [void]$req.Headers.TryAddWithoutValidation('Authorization', 'Bearer ' + $Token)
        $json = ConvertTo-Json -InputObject $Body -Depth 12 -Compress
        $content = New-Object System.Net.Http.ByteArrayContent(, [Text.Encoding]::UTF8.GetBytes($json))
        $content.Headers.Remove('Content-Type') | Out-Null
        [void]$content.Headers.TryAddWithoutValidation('Content-Type', 'application/json; charset=utf-8')
        $req.Content = $content
        $resp = $client.SendAsync($req).GetAwaiter().GetResult()
        $text = ''; if ($resp.Content) { $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult() }
        $wait = $null; $ra = $resp.Headers.RetryAfter
        if ($ra) { if ($null -ne $ra.Delta) { $wait = [Math]::Ceiling($ra.Delta.TotalSeconds) } elseif ($null -ne $ra.Date) { $wait = [Math]::Max(0, [Math]::Ceiling(($ra.Date - [DateTimeOffset]::UtcNow).TotalSeconds)) } }
        [pscustomobject]@{ StatusCode = [int]$resp.StatusCode; Body = $text; RetryAfter = $wait }
    } finally { $client.Dispose() }
}

function Get-SIMailGraphToken {
    <# SecurityInsight's own Graph token: the run's identity (managed identity in a container), else Get-SIGraphToken.
       -Fresh: a new one, never the kept one (Microsoft said that the kept one is too old). #>
    param([switch]$Fresh)
    Initialize-SIMailTransportState
    if (-not (Get-Command -Name Get-SIAzureToken -ErrorAction SilentlyContinue)) {
        $restFile = [IO.Path]::Combine($script:SIMailTransportRoot, 'engine', '_shared', 'SI-AzRest.ps1')
        $li = [IO.Path]::Combine($script:SIMailTransportRoot, 'engine', '_shared', 'SI-LogIngest.ps1')
        if ((Test-Path -LiteralPath $restFile) -and (Test-Path -LiteralPath $li)) { . $li; . $restFile }
    }
    if (Get-Command -Name Get-SIAzureToken -ErrorAction SilentlyContinue) {
        if ($Fresh -and (Get-Command -Name Get-SIAzureToken).Parameters.ContainsKey('ForceRefresh')) { return (Get-SIAzureToken -Audience Graph -ForceRefresh) }
        return (Get-SIAzureToken -Audience Graph)
    }
    if (Get-Command -Name Get-SIGraphToken -ErrorAction SilentlyContinue) { return (Get-SIGraphToken) }
    throw 'no Microsoft Graph token: SecurityInsight''s sign-in is not loaded'
}

function Get-SIMailFailureText {
    <# PURE. An exception with everything inside it, as one line. #>
    param([AllowNull()]$Exception)
    $t = New-Object System.Collections.Generic.List[string]; $x = $Exception; $n = 0
    while ($x -and $n -lt 8) { $m = "$($x.Message)".Trim(); if ($m -and -not @($t | Where-Object { $_.Contains($m) }).Count) { $t.Add($m) }; $x = $x.InnerException; $n++ }
    $t -join ' | '
}

function Test-SIMailAnswerLost {
    <#
        PURE. Did the connection break while the mail was handed over, so that nobody knows if it was taken? $true only when the
        text says that an open connection ended. A service that was never reached, a refused connection or sign-in, and a time
        limit that ran out are NOT that: such a mail counts as not sent and is tried again.
    #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ("$Text" -match '(?i)timed?[ -]?out|timeout|task was cancel|request was cancel|no such host|name or service not known|name resolution|actively refused|connection refused|no connection could be made|unable to connect|unreachable|SSL connection|authentication failed|certificate') { return $false }
    "$Text" -match '(?i)response ended prematurely|connection (was|has been|is) (unexpectedly |forcibly |prematurely )*(closed|reset|aborted|lost)|connection reset|forcibly closed|transport connection|error while copying content|unexpected end of stream|broken pipe'
}

function Get-SIMailSmtpRefused {
    <# PURE. The addresses the mail server refused, from the errors of Send-MailMessage; the others were taken. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Errors = @())
    $out = New-Object System.Collections.Generic.List[string]; $todo = New-Object System.Collections.Generic.Queue[object]
    foreach ($e in @($Errors)) { if ($e) { $todo.Enqueue($(if ($e -is [System.Management.Automation.ErrorRecord]) { $e.Exception } else { $e })) } }
    $n = 0
    while ($todo.Count -and $n -lt 5000) {
        $x = $todo.Dequeue(); $n++
        if ($x -is [System.Net.Mail.SmtpFailedRecipientsException]) { foreach ($i in @($x.InnerExceptions)) { if ($i) { $todo.Enqueue($i) } } }
        elseif ($x -is [System.Net.Mail.SmtpFailedRecipientException]) { $a = "$($x.FailedRecipient)".Trim().Trim('<', '>'); if ($a -and $out -notcontains $a) { $out.Add($a) } }
        elseif ($x -is [System.Exception] -and $x.InnerException) { $todo.Enqueue($x.InnerException) }
    }
    $out.ToArray()
}

function Send-SIMailGraphRequest {
    <#
        One mail to Microsoft Graph, tried again only when Microsoft surely did NOT take it: "too many requests" (429) and "busy"
        (503) after the wait it asked for (5 seconds when it did not say), and "the sign-in is too old" (401) with a new sign-in.
        At most three tries. A longer wait than two minutes is not waited for here: the mail counts as not sent and goes with a
        later run. Once a mail was refused for being busy, the mails of the next five minutes get one try each, so one report
        that must wait never holds up the rest. THROWS what the request throws (never tried again: it may have been taken).
    #>
    param([Parameter(Mandatory)][scriptblock]$Http, [Parameter(Mandatory)][scriptblock]$TokenProvider, [Parameter(Mandatory)][string]$Uri, [Parameter(Mandatory)]$Body)
    Initialize-SIMailTransportState
    $fresh = $false; $resp = $null
    foreach ($try in 1..3) {
        try { $tok = [string](& $TokenProvider $fresh) } catch { throw [System.InvalidOperationException]::new('the sign-in failed: ' + (Get-SIMailFailureText $_.Exception)) }
        $resp = & $Http $Uri $tok $Body
        $sc = [int]$resp.StatusCode
        if ($sc -eq 401 -and -not $fresh) { $fresh = $true; continue }
        if ($sc -notin 429, 503) { return $resp }
        $wait = 5.0
        if ($resp.PSObject.Properties['RetryAfter'] -and $null -ne $resp.RetryAfter) { $wait = [double]$resp.RetryAfter }
        if ($try -eq 3 -or $wait -gt 120 -or [datetime]::UtcNow -lt $script:SIMailBusyUntil) { break }
        Write-Host ('   Microsoft Graph is busy (HTTP {0}) -- trying again in {1} seconds' -f $sc, $wait)
        Start-Sleep -Seconds $wait
    }
    if ($resp -and [int]$resp.StatusCode -in 429, 503) { $script:SIMailBusyUntil = [datetime]::UtcNow.AddMinutes(5) }
    $resp
}

function Get-SIMailGraphError {
    <# PURE. @{ Code; Message } from a Graph error body. #>
    param([string]$Body)
    Initialize-SIMailTransportState
    try { $e = (ConvertFrom-Json -InputObject $Body).error; return [pscustomobject]@{ Code = [string]$e.code; Message = [string]$e.message } } catch { }
    [pscustomobject]@{ Code = ''; Message = "$Body" }
}

function Get-SIMailProbeVerdict {
    <#
        PURE. The answer to a probe -- sendMail as a mailbox with NO recipient, so nothing can be delivered:
          allowed    400 ErrorInvalidRecipients (or 202): the identity MAY send as that mailbox -- the request got past
                     authorization and failed only on the missing recipient
          denied     401 / 403 (ErrorAccessDenied): it may not
          not-found  404 / ErrorInvalidUser: no such mailbox
          error      anything else
    #>
    param([int]$StatusCode, [string]$Body)
    $e = Get-SIMailGraphError -Body $Body
    if ($StatusCode -eq 202) { return 'allowed' }
    if ($StatusCode -eq 400 -and ("$($e.Code)" -match '(?i)InvalidRecipients' -or "$($e.Message)" -match '(?i)recipient')) { return 'allowed' }
    if ($StatusCode -in 401, 403 -or "$($e.Code)" -match '(?i)AccessDenied|Authorization_RequestDenied') { return 'denied' }
    if ($StatusCode -eq 404 -or "$($e.Code)" -match '(?i)InvalidUser|ResourceNotFound|MailboxNotEnabled') { return 'not-found' }
    'error'
}

function Get-SIMailRestrictionVerdict {
    <#
        PURE. Is SecurityInsight's send right restricted to the shared mailbox? From: whether its Graph token carries a
        tenant-wide Mail.Send (roles claim), the probe as the shared mailbox (-Self) and as another mailbox (-Other, empty
        when there is none), and an Exchange administrator's attestation. Returns @{ State; Detail; AllowsSend }:
          verified       may send as the shared mailbox, may NOT send as another one (RBAC for Applications)
          legacy-policy  the same, but through a tenant-wide Mail.Send that an Application Access Policy restricts --
                         works; move to RBAC for Applications
          unrestricted   may send as another mailbox -- REFUSED, in red
          not-granted    may not send as the shared mailbox yet (role assignment missing, or not active yet)
          unverified     (no longer answered when the identity holds no tenant-wide Mail.Send: see below)
        Owner 2026-10-19 ("you cannot do that. we need a generic fix for this"): an identity WITHOUT the tenant-wide Graph
        Mail.Send (roles claim) that may send as the shared mailbox can only send through Exchange's role scoped to that
        mailbox -- that IS the restriction, proved by the token itself: 'verified', no probe mailbox needed. A probe mailbox
        stays an extra proof; a probe that cannot be used (e.g. it does not exist) never blocks sending, it adds a note.
          error          a probe failed in a way that says nothing
    #>
    param([bool]$TokenHasMailSend, [string]$Self, [string]$Other, [string]$Mailbox, [string]$ProbeMailbox, [string]$Attestation)
    Initialize-SIMailTransportState
    $s = { param($st, $d) [pscustomobject]@{ State = $st; Detail = $d; AllowsSend = ($script:SIMailAllowedStates -contains $st) } }
    if ($Self -eq 'not-found') { return (& $s 'not-granted' ("the mailbox {0} does not exist (or is not a mailbox)" -f $Mailbox)) }
    if ($Self -eq 'denied') { return (& $s 'not-granted' ("SecurityInsight may not send as {0} yet: Exchange's 'Application Mail.Send' role assignment for its identity is missing or not active yet (it can take up to 2 hours) -- setup\Set-SIMail.ps1" -f $Mailbox)) }
    if ($Self -ne 'allowed') { return (& $s 'error' ("the send right on {0} could not be checked" -f $Mailbox)) }
    if ($Other -eq 'allowed') {
        $why = if ($TokenHasMailSend) { 'its identity holds the tenant-wide Microsoft Graph permission Mail.Send -- remove it (setup\Set-SIMail.ps1 -Apply does)' } else { 'its Exchange role assignment is not scoped to the shared mailbox' }
        return (& $s 'unrestricted' ("Mail.Send is not restricted to the shared mailbox: SecurityInsight could also send as {0}; {1}" -f $ProbeMailbox, $why))
    }
    if ($Other -eq 'denied') {
        if ($TokenHasMailSend) { return (& $s 'legacy-policy' ("restricted to {0} by an Application Access Policy (the older way) -- move to Exchange RBAC for Applications (setup\Set-SIMail.ps1)" -f $Mailbox)) }
        return (& $s 'verified' ("restricted to {0}: sending as {1} is refused" -f $Mailbox, $ProbeMailbox))
    }
    if ($TokenHasMailSend) { return (& $s 'unrestricted' 'SecurityInsight''s identity holds the tenant-wide Microsoft Graph permission Mail.Send and no other mailbox proved it restricted -- remove it (setup\Set-SIMail.ps1 -Apply does)') }
    if ("$Attestation".Trim()) { return (& $s 'verified' ("restricted to {0} (confirmed by the Exchange administrator: {1})" -f $Mailbox, "$Attestation".Trim())) }
    # no tenant-wide Mail.Send + allowed as the shared mailbox: the only send right is the role scoped to that mailbox
    $d = "restricted by Exchange RBAC for Applications: the identity holds no tenant-wide Mail.Send; its only send right is the role scoped to {0}" -f $Mailbox
    if ("$ProbeMailbox".Trim()) {
        if ($Other -eq 'not-found') { $d += ("; the probe mailbox {0} does not exist -- remove or correct SI_Mail_ProbeMailbox" -f "$ProbeMailbox".Trim()) }
        elseif ("$Other".Trim()) { $d += ("; the probe mailbox {0} could not be used ({1})" -f "$ProbeMailbox".Trim(), $Other) }
    }
    & $s 'verified' $d
}

function Get-SIMailRestriction {
    <#
        Probes the restriction as SecurityInsight's identity (two sendMail calls with no recipient: nothing is sent) and
        returns @{ State; Detail; AllowsSend; Mailbox; CheckedUtc }. Cached per process and mailbox. Never throws.
    #>
    param([Parameter(Mandatory)]$Settings, [scriptblock]$Http, [scriptblock]$TokenProvider, [switch]$Force)
    Initialize-SIMailTransportState
    $mb = [string]$Settings.SharedMailbox
    $key = ('{0}|{1}' -f $mb, $Settings.ProbeMailbox).ToLowerInvariant()
    if (-not $Force -and $script:SIMailRestrictionCache.ContainsKey($key)) { return $script:SIMailRestrictionCache[$key] }
    if (-not $Http) { $Http = { param($u, $t, $b) Invoke-SIMailHttp -Uri $u -Token $t -Body $b } }
    if (-not $TokenProvider) { $TokenProvider = { Get-SIMailGraphToken } }
    $now = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
    try {
        $tok = [string](& $TokenProvider)
        $roles = @()
        try { $p = $tok.Split('.')[1].Replace('-', '+').Replace('_', '/'); while ($p.Length % 4) { $p += '=' }; $roles = @(([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($p)) | ConvertFrom-Json).roles) } catch { }
        $probeBody = [ordered]@{ message = [ordered]@{ subject = 'SecurityInsight permission check (never delivered: no recipient)'; body = [ordered]@{ contentType = 'Text'; content = '-' }; toRecipients = @() }; saveToSentItems = $false }
        # what Microsoft Graph answered each probe (status + error code), so a check that says nothing is logged as WHAT it
        # got (live 2026-11-13: an incident's answers could not be told apart -- 5xx, 403 or a timeout)
        $answers = New-Object System.Collections.Generic.List[string]
        $ask = { param($box)
            $r = & $Http ('https://graph.microsoft.com/v1.0/users/{0}/sendMail' -f [uri]::EscapeDataString($box)) $tok $probeBody
            $ge = Get-SIMailGraphError -Body ([string]$r.Body)
            $answers.Add(('HTTP {0}{1}' -f [int]$r.StatusCode, $(if ("$($ge.Code)".Trim()) { ' ' + [string]$ge.Code } else { '' })))
            Get-SIMailProbeVerdict -StatusCode ([int]$r.StatusCode) -Body ([string]$r.Body) }
        $self = & $ask $mb
        $other = ''
        if ($self -eq 'allowed' -and "$($Settings.ProbeMailbox)".Trim() -and "$($Settings.ProbeMailbox)".Trim() -ne $mb) { $other = & $ask ([string]$Settings.ProbeMailbox) }
        $v = Get-SIMailRestrictionVerdict -TokenHasMailSend ($roles -contains 'Mail.Send') -Self $self -Other $other -Mailbox $mb -ProbeMailbox ([string]$Settings.ProbeMailbox) -Attestation ([string]$Settings.Attestation)
        if ([string]$v.State -eq 'error' -and $answers.Count) { $v.Detail = ('{0} (Microsoft Graph answered {1})' -f $v.Detail, ($answers.ToArray() -join ', ')) }
    } catch {
        $v = [pscustomobject]@{ State = 'error'; Detail = ('the send right could not be checked: {0}' -f $_.Exception.Message); AllowsSend = $false }
    }
    $out = [pscustomobject]@{ State = $v.State; Detail = $v.Detail; AllowsSend = [bool]$v.AllowsSend; Mailbox = $mb; CheckedUtc = $now }
    $script:SIMailRestrictionCache[$key] = $out
    $out
}

function ConvertTo-SIMailRestrictionJson {
    <# PURE. The cfg.InstallState 'MailRestriction' value (<= 400 characters). #>
    param([Parameter(Mandatory)]$Restriction)
    $d = [string]$Restriction.Detail
    $mk = { param($det) ConvertTo-Json -Compress -InputObject ([ordered]@{ state = [string]$Restriction.State; detail = $det; mailbox = [string]$Restriction.Mailbox; checkedUtc = [string]$Restriction.CheckedUtc }) }
    $j = & $mk $d
    while ($j.Length -gt 400 -and $d.Length -gt 10) { $d = $d.Substring(0, [Math]::Max(10, $d.Length - ($j.Length - 400) - 3)) + '...'; $j = & $mk $d }
    $j
}

function Write-SIMailRestrictionState {
    <# The restriction, for the web app's Mail card and home banner: cfg.InstallState 'MailRestriction'. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)]$Restriction, [string]$By = 'SecurityInsight mail')
    $sql = @'
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
MERGE cfg.InstallState AS t USING (SELECT N'MailRestriction' AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By
WHEN NOT MATCHED THEN INSERT (Name, Value, UpdatedBy) VALUES (N'MailRestriction', @Value, @By);
'@
    try { $null = & $Invoke $sql @{ Value = (ConvertTo-SIMailRestrictionJson -Restriction $Restriction); By = $By } 'nonquery'; $true } catch { $false }
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE SEND RECORD (#719, 2026-10-17): every mail Send-SIMail tries to send leaves its outcome in cfg.InstallState --
#  'MailLastSent' (the newest mail handed over) and 'MailLastFailed' (the newest one that was not, with its error). The
#  heartbeat's Mail field reads both (Get-SIHeartbeatMail): the close-loop, RA, guard, management-summary and other
#  mails do not go through an outbox, so the outboxes alone left Mail.lastSentUtc days behind. Written by the engine in
#  the same way as 'MailRestriction' (Write-SIMailRestrictionState); the web app never writes these rows.
# ---------------------------------------------------------------------------------------------------------------------
function ConvertTo-SIMailSendRecordJson {
    <# PURE. The cfg.InstallState 'MailLastSent' / 'MailLastFailed' value (<= 400 characters): { utc, mode[, from][, error] }.
       #1568 (framework ONE-SENDER-1 D): from = the sender address this send USED (a mail address only, else left out) -- the
       heartbeat's Mail.drift compares it with the install's one sender. #>
    param([Parameter(Mandatory)][datetime]$Utc, [AllowEmptyString()][string]$Mode = '', [AllowNull()][AllowEmptyString()][string]$ErrorText,
          [AllowNull()][AllowEmptyString()][string]$From)
    $u = $Utc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    $fr = "$From".Trim(); if ($fr -notmatch '^[^\s@<>"]{1,64}@[A-Za-z0-9.-]{1,189}$') { $fr = '' }
    $mk = { param($e) $o = [ordered]@{ utc = $u; mode = [string]$Mode }; if ($fr) { $o.from = $fr }; if ($null -ne $e) { $o.error = $e }; ConvertTo-Json -Compress -InputObject $o }
    if (-not "$ErrorText".Trim()) { return (& $mk $null) }
    $e = ("$ErrorText".Trim() -replace '\s+', ' ')
    if ($e.Length -gt 300) { $e = $e.Substring(0, 297) + '...' }
    $j = & $mk $e
    while ($j.Length -gt 400 -and $e.Length -gt 10) { $e = $e.Substring(0, [Math]::Max(10, $e.Length - ($j.Length - 400) - 3)) + '...'; $j = & $mk $e }
    $j
}

function Get-SIMailSendRecordSql {
    <# PURE. One row of cfg.InstallState by its key (@Name = MailLastSent | MailLastFailed). A mail that went out ends the
       trouble the last one had: its old error text goes with it (when it failed stays). #>
@'
IF OBJECT_ID(N'cfg.InstallState') IS NOT NULL
MERGE cfg.InstallState WITH (HOLDLOCK) AS t USING (SELECT @Name AS Name) AS s ON t.Name = s.Name
WHEN MATCHED THEN UPDATE SET Value = @Value, UpdatedAt = SYSUTCDATETIME(), UpdatedBy = @By
WHEN NOT MATCHED THEN INSERT (Name, Value, UpdatedBy) VALUES (@Name, @Value, @By);
IF @Name = N'MailLastSent' AND OBJECT_ID(N'cfg.InstallState') IS NOT NULL
    UPDATE cfg.InstallState SET Value = JSON_MODIFY(Value, N'$.error', NULL) WHERE Name = N'MailLastFailed' AND ISJSON(Value) = 1 AND JSON_VALUE(Value, N'$.error') IS NOT NULL;
'@
}

function Write-SIMailSendRecord {
    <# The outcome of one send -> cfg.InstallState 'MailLastSent' (-Sent) or 'MailLastFailed'. Never throws; $true when written. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [bool]$Sent, [AllowNull()][AllowEmptyString()][string]$ErrorText,
          [AllowEmptyString()][string]$Mode = '', [datetime]$NowUtc = [datetime]::UtcNow, [string]$By = 'SecurityInsight mail',
          [AllowNull()][AllowEmptyString()][string]$From)
    $name = if ($Sent) { 'MailLastSent' } else { 'MailLastFailed' }
    $err = if ($Sent) { $null } elseif ("$ErrorText".Trim()) { $ErrorText } else { 'the mail was not sent' }
    try { $null = & $Invoke (Get-SIMailSendRecordSql) @{ Name = $name; Value = (ConvertTo-SIMailSendRecordJson -Utc $NowUtc -Mode $Mode -ErrorText $err -From $From); By = $By } 'nonquery'; $true } catch { $false }
}

function Get-SIMailSendRecordInvoke {
    <#
        The SQL seam the send record uses: $global:SI_MailSendRecordInvoke when a job (or a test) set one; else, once per
        process, the Pro database from the job's globals (SI_ProSqlServer / _SqlDatabase, else the data backend's) through
        New-SIDataSqlInvoke when the job loaded it. $null = no record (no database, or none could be opened). Never throws.
    #>
    if ($global:SI_MailSendRecordInvoke -is [scriptblock]) { return $global:SI_MailSendRecordInvoke }
    if ($global:SI_MailSendRecordUnavailable) { return $null }
    $inv = $null
    try {
        if (Get-Command -Name New-SIDataSqlInvoke -ErrorAction SilentlyContinue) {
            foreach ($pair in @(@('SI_ProSqlServer', 'SI_ProSqlDatabase'), @('SI_Pro_DataSqlServer', 'SI_Pro_DataSqlDatabase'))) {
                $s = "$(Get-Variable -Name $pair[0] -Scope Global -ValueOnly -ErrorAction SilentlyContinue)".Trim()
                $d = "$(Get-Variable -Name $pair[1] -Scope Global -ValueOnly -ErrorAction SilentlyContinue)".Trim()
                if ($s -and $d) { $inv = New-SIDataSqlInvoke -Server $s -Database $d -AppId $global:SI_SPN_AppId -TenantId $global:SI_SPN_TenantId -CertThumbprint $global:SI_SPN_CertThumbprint; break }
            }
        }
    } catch { $inv = $null }
    if ($inv -is [scriptblock]) { $global:SI_MailSendRecordInvoke = $inv; return $inv }
    $global:SI_MailSendRecordUnavailable = $true
    $null
}

# ---------------------------------------------------------------------------------------------------------------------
#  THE MAIL FORWARD (#765, owner 2026-10-19: "is it possible to define mail forward on accounts like in pim, so each admin
#  account also get the repots but using their normal office"). A person on the Access page (cfg.AccessAssignment) may have
#  ForwardTo -- "Send SecurityInsight mail to". Send-SIMail applies it to EVERY mail it sends (the jobs' own report and
#  alert mails, and every mail the web app queued in an outbox: approvals, owners, notifications, management summaries):
#  a recipient that names that person -- by object id or their own mail / sign-in name; a name shown that is a mail
#  address only when nothing else is known about that person and the address is nobody else's -- gets the mail at the
#  forward instead, never at both; the list is de-duplicated. An address that two people have (a colleague got the address of
#  somebody who left) follows a forward only when both have that same one: else the mail stays at the address. Anyone
#  not in the table is unchanged. The web app validates the address before it is stored (Auth\MailForward.cs, the same
#  rules and the same test cases: MailForwardTests / SIv3-MailForward.Tests.ps1); a stored value that is not a real
#  address is never used.
# ---------------------------------------------------------------------------------------------------------------------
$script:SIMailForwardSentinels = @('false', 'none', 'n/a', 'na', 'null', 'nil', 'no', '0', '-', '--', 'empty')
$script:SIMailForwardCache = $null
$script:SIMailForwardWarned = $false

function Test-SIMailAddress {
    <# PURE. A real mail address: one local part, one @, a domain with a dot and a letter top-level domain; no name, no list. #>
    param([AllowNull()][AllowEmptyString()][string]$Address)
    $v = "$Address".Trim()
    if ($v.Length -le 5 -or $v.Length -gt 320) { return $false }
    if ($v.Contains('..') -or $v.StartsWith('.') -or $v.Contains('.@')) { return $false }
    return ($v -cmatch '^[A-Za-z0-9.!#$%&''*+/=?^_`{|}~-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$')
}

function ConvertTo-SIMailForward {
    <# PURE. A stored / typed forward as the transport uses it: '' for a blank or a sentinel (FALSE, none, n/a, 0, ...) and
       for anything that is not a real mail address (never used); else the address, lower-case. #>
    param([AllowNull()][AllowEmptyString()][string]$Value)
    Initialize-SIMailTransportState
    $v = "$Value".Trim()
    if (-not $v -or $script:SIMailForwardSentinels -contains $v.ToLowerInvariant()) { return '' }
    if (-not (Test-SIMailAddress $v)) { return '' }
    $v.ToLowerInvariant()
}

function Get-SIMailForwardSql {
    <# PURE. The people with a forward or a mail address (no column yet = none: a database one schema version behind). Those
       without a forward are read too: an address they have is not somebody else's to send on. #>
@'
IF OBJECT_ID(N'cfg.AccessAssignment') IS NOT NULL AND COL_LENGTH(N'cfg.AccessAssignment', N'ForwardTo') IS NOT NULL
    EXEC (N'SELECT PrincipalId, DisplayName, AccountMail, ForwardTo FROM cfg.AccessAssignment WHERE PrincipalType = N''User'' AND (ForwardTo IS NOT NULL OR AccountMail IS NOT NULL OR DisplayName LIKE N''%_@_%'');');
ELSE
    SELECT CAST(NULL AS nvarchar(64)) AS PrincipalId, CAST(NULL AS nvarchar(256)) AS DisplayName, CAST(NULL AS nvarchar(320)) AS AccountMail, CAST(NULL AS nvarchar(320)) AS ForwardTo WHERE 1 = 0;
'@
}

function ConvertTo-SIMailForwardMap {
    <# PURE. Rows (PrincipalId, DisplayName, AccountMail, ForwardTo) -> @{ '<key, lower-case>' = '<forward>' }: the object id and
       the account mail of every person whose forward is a real address; the shown name only when it is an address, the person
       has no account mail and nobody else has that address. An address of several people is in it only when they all have the
       same forward; the others are added to -Unclear (the caller says it). The same rules as the web app's MailForward.cs. #>
    param([AllowNull()][AllowEmptyCollection()][object[]]$Rows = @(), [AllowNull()][System.Collections.Generic.List[string]]$Unclear)
    $map = @{}; $people = New-Object System.Collections.Generic.List[object]; $own = @{}
    foreach ($r in @($Rows)) {
        if (-not $r) { continue }
        $get = { param($n) if ($r -is [System.Collections.IDictionary]) { "$($r[$n])" } elseif ($r.PSObject.Properties[$n]) { "$($r.$n)" } else { '' } }
        $mail = (& $get 'AccountMail').Trim(); $name = (& $get 'DisplayName').Trim()
        $p = [pscustomobject]@{ Id = (& $get 'PrincipalId').Trim().ToLowerInvariant(); Forward = [string](ConvertTo-SIMailForward (& $get 'ForwardTo'))
                                Mail = $(if (Test-SIMailAddress $mail) { $mail.ToLowerInvariant() } else { '' }); Name = $(if (Test-SIMailAddress $name) { $name.ToLowerInvariant() } else { '' }) }
        $people.Add($p); if ($p.Mail) { $own[$p.Mail] = $true }
    }
    $byAddress = @{}
    foreach ($p in $people) {
        if ($p.Id -and $p.Forward -and -not $map.ContainsKey($p.Id)) { $map[$p.Id] = $p.Forward }
        $a = if ($p.Mail) { $p.Mail } elseif ($p.Name -and -not $own.ContainsKey($p.Name)) { $p.Name } else { '' }
        if ($a) { if (-not $byAddress.ContainsKey($a)) { $byAddress[$a] = New-Object System.Collections.Generic.List[string] }; $byAddress[$a].Add($p.Forward) }
    }
    foreach ($a in @($byAddress.Keys)) {
        $f = @($byAddress[$a] | Sort-Object -Unique)
        if ($f.Count -eq 1) { if ($f[0]) { $map[$a] = $f[0] } }
        elseif ($null -ne $Unclear) { $Unclear.Add($a) }
    }
    $map
}

function Resolve-SIMailRecipients {
    <# PURE. The list as it is sent: each address the map names is replaced by its forward (never both), de-duplicated
       case-insensitively (the first place of each kept). Returns @{ To (string[]); Changed (@{ From; To }[]) }. #>
    param([AllowNull()][AllowEmptyCollection()][string[]]$To = @(), [AllowNull()][hashtable]$Map)
    $out = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $changed = New-Object System.Collections.Generic.List[object]
    foreach ($raw in @($To | ForEach-Object { "$_" -split '[;,]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $target = $raw
        if ($Map) {
            $k = $raw.ToLowerInvariant()
            if ($Map.ContainsKey($k) -and $Map[$k] -and $Map[$k] -ne $k) { $target = [string]$Map[$k]; $changed.Add([pscustomobject]@{ From = $raw; To = $target }) }
        }
        if ($seen.Add($target)) { $out.Add($target) }
    }
    [pscustomobject]@{ To = [string[]]$out.ToArray(); Changed = @($changed.ToArray()) }
}

function Get-SIMailRefusedPeople {
    <# The people behind the addresses a mail server refused: who follows a forward ("Send SecurityInsight mail to") was refused at
       that address, while a queue and a page know the person. Nobody of -To is behind them = the addresses as they are
       (-OnlyPeople: nobody). Never throws. #>
    param([AllowNull()][AllowEmptyCollection()][string[]]$To = @(), [AllowNull()][AllowEmptyCollection()][string[]]$Refused = @(), [switch]$OnlyPeople)
    $no = @($Refused | ForEach-Object { "$_".Trim() } | Where-Object { $_ })
    if (-not $no.Count) { return }
    $map = @{}; try { $map = Get-SIMailForwardMap } catch { $map = @{} }
    $people = @($To | Where-Object { "$_".Trim() } | Where-Object { $a = $_; ($no -contains $a) -or @((Resolve-SIMailRecipients -To $a -Map $map).To | Where-Object { $no -contains $_ }).Count })
    if ($people.Count) { $people } elseif (-not $OnlyPeople) { $no }
}

function Write-SIMailNotDelivered {
    <#
        A MAIL THAT STANDS IN NO QUEUE AND DID NOT REACH SOMEBODY: call this right after the send. When the mail server refused an
        address while the others have the mail, or its answer was lost, one row goes in sidata.MailSendRecord (Kind 'not-delivered':
        to whom, which mail, why), and Settings > E-mail lists it with the mails that were not sent. It is not sent again: the
        next one goes to the corrected address. -Why: another reason than what the last send said. Nothing went wrong = nothing
        is written. Never throws and never fails a mail.
    #>
    param([AllowNull()][scriptblock]$Invoke, [AllowNull()][AllowEmptyCollection()][string[]]$To = @(), [string]$Subject, [string]$Why, [scriptblock]$Log)
    $who = @($To)
    if (-not $Why) {
        $o = $global:SI_MailLastOutcome; if ($null -eq $o) { return }
        $no = @($o.Refused | Where-Object { "$_".Trim() })
        if ($no.Count) { $who = @(Get-SIMailRefusedPeople -To $To -Refused $no); $Why = 'not sent: the mail server refused the address {0}; the other receivers have the mail' -f ($no -join ', ') }
        elseif ($o.Doubt) { $Why = 'not known if it arrived: ' + ([string]$o.Error -replace '^it is not known if the mail arrived: ', '') }
        else { return }
    }
    $line = "'{0}' to {1}: {2}" -f $Subject, ($who -join ', '), $Why
    if ($Log) { & $Log 'WARN' $line } else { Write-Host ('[WARN] ' + $line) }
    try {
        if (-not $Invoke) { $Invoke = Get-SIMailSendRecordInvoke }
        if (-not $Invoke) { return }
        $cut = { param([string]$s, [int]$n) if ($s.Length -gt $n) { $s.Substring(0, $n - 3) + '...' } else { $s } }
        $what = ConvertTo-Json -Compress -InputObject ([ordered]@{ to = (& $cut ($who -join ', ') 500); subject = (& $cut $Subject 200); why = (& $cut $Why 500) })
        $null = & $Invoke "IF OBJECT_ID(N'sidata.MailSendRecord') IS NOT NULL INSERT sidata.MailSendRecord (MailKey, Kind, State, SentAt, LastError) VALUES (@MailKey, N'not-delivered', N'sent', SYSUTCDATETIME(), @What);" @{ MailKey = 'not-delivered|' + [guid]::NewGuid().ToString('N'); What = $what } 'nonquery'
    } catch { Write-Host ('   note: that could not be written down for the page Settings > E-mail ({0})' -f $_.Exception.Message) }
}

function Get-SIMailForwardMap {
    <# The forwards of the people with access, read once per 10 minutes per process: $global:SI_MailForwardMap when a job (or a
       test) set one; else the Pro database through the same seam as the send record (Get-SIMailSendRecordInvoke). Cannot
       be read = @{} (every address as given) and ONE line in the log. Never throws. #>
    param([scriptblock]$Invoke)
    Initialize-SIMailTransportState
    if ($global:SI_MailForwardMap -is [hashtable]) { return $global:SI_MailForwardMap }
    if ($script:SIMailForwardCache -and $script:SIMailForwardCache.Until -gt [datetime]::UtcNow) { return $script:SIMailForwardCache.Map }
    $map = @{}
    try {
        $inv = if ($Invoke) { $Invoke } else { Get-SIMailSendRecordInvoke }
        # the reader answers its rows as ONE array (', $rows'): unrolled here, so each row is a row
        $unclear = New-Object System.Collections.Generic.List[string]
        if ($inv) { $map = ConvertTo-SIMailForwardMap -Rows @(& $inv (Get-SIMailForwardSql) @{} 'rows' | ForEach-Object { $_ }) -Unclear $unclear }
        foreach ($a in $unclear) { Write-Host ('   note: {0} is the address of more than one person on the Access page, and they do not have the same "Send SecurityInsight mail to". The forward was not used: the mail goes to the address itself. Remove the person who left on the Access page.' -f $a) }
        $script:SIMailForwardCache = @{ Map = $map; Until = [datetime]::UtcNow.AddMinutes(10) }
    } catch {
        if (-not $script:SIMailForwardWarned) { Write-Host ('   note: the mail forwards of the people with access could not be read ({0}) -- every mail goes to the addresses as given' -f $_.Exception.Message); $script:SIMailForwardWarned = $true }
        $script:SIMailForwardCache = @{ Map = @{}; Until = [datetime]::UtcNow.AddMinutes(10) }
    }
    $map
}

function Send-SIMail {
    <#
        THE send. -Settings from Get-SIMailSettings (or Get-SIGuardSmtp / Get-SICloseLoopMailSmtp, the same object).
        Returns @{ Sent; Mode; Off; Error; Dropped (attachments left out); Restriction; Text; Pdf (its file name); PdfError;
        Delivered (who has it); Refused (the addresses the mail server refused while the others have it: Sent is $true, and only
        these are tried again); Doubt (the answer was lost: Sent is $false, and it is not known if it arrived) }. The same
        Sent / Delivered / Refused / Doubt / Error stand in $global:SI_MailLastOutcome until the next mail, for a sender that
        reaches this function through another one.
        NEVER throws; diagnostics are
        written to the host. -Http / -TokenProvider are the Graph seams (tests); -PdfBuilder the PDF seam ({ param($Subject, $Html) @{ Bytes; Error } }); -NoPdf: no PDF (a sign-in mail).
    #>
    param([Parameter(Mandatory)]$Settings, [Parameter(Mandatory)][string[]]$To, [string[]]$Cc = @(), [Parameter(Mandatory)][string]$Subject,
          [Parameter(Mandatory)][AllowEmptyString()][string]$BodyHtml, [string[]]$Attachments = @(),
          [ValidateSet('Normal', 'High', 'Low')][string]$Priority = 'Normal', [scriptblock]$Http, [scriptblock]$TokenProvider,
          [switch]$NoPdf, [scriptblock]$PdfBuilder,
          # MAIL-3 (#653): the subject's severity word (Failed | Warning | ActionNeeded; none = a report or information mail)
          # and a support ticket number -- both optional; Get-SIMailSubject builds the whole subject
          [AllowNull()][AllowEmptyString()][string]$Severity, [AllowNull()][AllowEmptyString()][string]$Ticket)
    Initialize-SIMailTransportState
    # Held = 'check-unreadable' when the mail is held ONLY because the send right could not be checked (Microsoft did not
    # give an answer that says anything) -- not a proven refusal; the caller may treat it as a warning, never as sent
    $res = [ordered]@{ Sent = $false; Mode = [string]$Settings.Mode; Off = [bool]$Settings.Off; Error = $null; Dropped = @(); Restriction = $null; Text = ''; Pdf = $null; PdfError = $null; Held = ''; Delivered = @(); Refused = @(); Doubt = $false }
    $global:SI_MailLastOutcome = $null
    $fail = { param($m) $res.Error = $m; Write-Host ('   mail NOT sent: ' + $m); [pscustomobject]$res }
    $mode = if ($Settings.Mode) { [string]$Settings.Mode } else { 'smtp' }
    if ($Settings.Off) { Write-Host '   mail is off (SI_Mail_Mode = none) -- not sent'; $res.Error = 'mail is off (SI_Mail_Mode = none)'; return [pscustomobject]$res }
    if (@($Settings.Problems).Count) { return (& $fail ((@($Settings.Problems)) -join '; ')) }
    $to = @($To | ForEach-Object { "$_" -split '[;,]' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if (-not $to.Count) { return (& $fail 'the mail has no recipient') }
    # #765 (owner 2026-10-19, "mail forward on accounts like in pim"): a recipient who is a person on the Access page with
    # "Send SecurityInsight mail to" gets the mail THERE, never at both; the list is de-duplicated. A mail that carries a
    # one-time secret (-NoPdf: a sign-in link or code) goes only to the address it was made for. Never fails a mail: the
    # forwards that cannot be read leave every address as it is (one line says so).
    if (-not $NoPdf) {
        try {
            $fwMap = Get-SIMailForwardMap
            $fw = Resolve-SIMailRecipients -To $to -Map $fwMap
            foreach ($c in @($fw.Changed)) { Write-Host ('   mail for {0} goes to {1} (their "Send SecurityInsight mail to" on Access)' -f $c.From, $c.To) }
            $to = @($fw.To)
            if (@($Cc | Where-Object { "$_".Trim() }).Count) {
                $ccr = Resolve-SIMailRecipients -To $Cc -Map $fwMap
                $Cc = @(@($ccr.To) | Where-Object { $to -notcontains $_ })
            }
        } catch { Write-Host ('   note: the mail forwards could not be applied ({0}) -- sent to the addresses as given' -f $_.Exception.Message) }
    }
    # MAIL-1 / MAIL-3: every mail names its environment -- the subject ('[<Name>] ... [SecurityInsight]') and the footer
    # (name, ring, edition), built here once for every sender
    $envInfo = if ($Settings.PSObject.Properties['Environment'] -and $Settings.Environment) { $Settings.Environment } else { Get-SIMailEnvironment }
    $Subject = Get-SIMailSubject -Subject $Subject -Environment $envInfo -Severity $Severity -Ticket $Ticket
    # MAIL-2 / #573: EVERY body goes through the one layout -- real paragraphs, explicit spacing, never raw text in HTML.
    # One HTML body: Graph sendMail takes one body, and so does the SMTP transport; .Text is the CRLF text rendering.
    $formatted = Format-SIMailBody -BodyHtml $BodyHtml -Title $Subject
    $BodyHtml = [string]$formatted.Html
    # #1211 MAIL-ENV: the FIRST line of every body is the subject ('[PROD] adatum-prod - ...'), then the tenant (name + id);
    # a sign-in mail (-NoPdf) stays short: the first line only
    $BodyHtml = Add-SIMailEnvironmentLines -BodyHtml $BodyHtml -Subject $Subject -Environment $envInfo -Short:$NoPdf
    # #710 (owner 2026-10-16): ONE line under the summary -- "See details and history: <the install's page in the Invardia
    # portal>" -- only when Invardia has named the environment, only in a mail that has a summary (or a place-holder at
    # its top: the daily close-loop mail and the management summary, owner 2026-10-16), never in a mail that
    # carries a one-time secret (-NoPdf). Never fails a mail.
    if (-not $NoPdf) {
        try {
            $eid = if ($envInfo -and $envInfo.PSObject.Properties['InvardiaEnvironmentId']) { [string]$envInfo.InvardiaEnvironmentId } else { '' }
            if ($eid) { $BodyHtml = Add-SIInvardiaPortalLink -BodyHtml $BodyHtml -EnvironmentId $eid }
        } catch { }
    }
    # the place-holder of a mail that asks for the line at its top is never sent (no id, or a -NoPdf mail)
    try { $BodyHtml = Remove-SIInvardiaPortalLinkAnchor $BodyHtml } catch { }
    # a source on its last good collection: every mail that carries data says so, in the same sentence the pages show
    # (never fails a mail; a sign-in mail -- -NoPdf -- carries no data and no note)
    if (-not $NoPdf) {
        try {
            if (-not (Get-Command -Name Get-SISourceMailNotes -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-SourceState.ps1') }
            $BodyHtml = Add-SIMailSourceNote -BodyHtml $BodyHtml -Notes @(Get-SISourceMailNotes)
        } catch { }
    }
    $BodyHtml = Add-SIMailFooter -BodyHtml $BodyHtml -Environment $envInfo
    $res.Text = ConvertTo-SIMailText -Html $BodyHtml

    # #574: ONE PDF of the mail -- its summary, facts and detail, exactly what the body shows (built from the body as it is
    # sent). Attached LAST, so a large report workbook keeps its place; over the attachment budget it is left out like
    # any attachment. A PDF that cannot be built never blocks the mail: it goes without it, and says so. -NoPdf: a mail
    # that carries a one-time secret (a sign-in link or code) never gets a copy of it in a file.
    $pdfPath = $null
    if (-not $NoPdf) {
        $pdf = $null
        try {
            $pdf = if ($PdfBuilder) { & $PdfBuilder $Subject $BodyHtml } else { New-SIMailPdf -Title $Subject -Html $BodyHtml -Footer ('SecurityInsight' + $(if ($envInfo -and $envInfo.Display) { ' - ' + [string]$envInfo.Display } else { '' })) }
        } catch { $pdf = [pscustomobject]@{ Bytes = $null; Error = ('the PDF could not be built: ' + $_.Exception.Message) } }
        if ($pdf -and $pdf.Bytes) {
            try {
                $pdfPath = Save-SIMailPdf -Bytes ([byte[]]$pdf.Bytes) -Subject $Subject
                $Attachments = @(@($Attachments | Where-Object { "$_".Trim() }) + @($pdfPath))
                $res.Pdf = Split-Path -Leaf $pdfPath
            } catch { $res.PdfError = 'the PDF could not be saved: ' + $_.Exception.Message }
        } else {
            $res.PdfError = if ($pdf -and $pdf.Error) { [string]$pdf.Error } else { 'the PDF could not be built' }
        }
        if ($res.PdfError) { Write-Host ('   warning: the mail goes without its PDF -- ' + $res.PdfError) }
    }
    try {

    if ($mode -eq 'sharedMailbox') {
        $r = Get-SIMailRestriction -Settings $Settings -Http $Http -TokenProvider $TokenProvider
        $res.Restriction = $r
        if (-not $r.AllowsSend -and [string]$r.State -eq 'error') {
            # live 2026-11-13: Microsoft's sendMail answered nothing usable during an incident -- "could not be checked" is
            # NOT "not restricted": held, said as what it is; the next run checks again
            $res.Held = 'check-unreadable'
            return (& $fail ('the send right on the shared mailbox could not be checked, so SecurityInsight does not send this time; the next run checks again. ' + $r.Detail))
        }
        if (-not $r.AllowsSend) { return (& $fail ('Mail.Send is not restricted to the shared mailbox yet -- SecurityInsight does not send until it is. ' + $r.Detail)) }
        if ($r.State -eq 'legacy-policy') { Write-Host ('   note: ' + $r.Detail) }
        # Graph takes about 4 MB for the whole request: a long text leaves less room for the files (0.0, not 0: with a whole number
        # PowerShell takes the whole-number Max and rounds 2.6 MB up to 3)
        $textMb = [Text.Encoding]::UTF8.GetByteCount((ConvertTo-Json -InputObject $BodyHtml -Compress)) / 1MB
        $plan = Get-SIMailAttachmentPlan -Paths $Attachments -MaxMb ([Math]::Max(0.0, [Math]::Min([double]$Settings.MaxAttachmentMb, 3.9 - $textMb)))
        $res.Dropped = @($plan.Dropped)
        $BodyHtml = Add-SIMailNotAttachedNote -BodyHtml $BodyHtml -Dropped $plan.Dropped; if (@($plan.Dropped).Count) { $res.Text = ConvertTo-SIMailText -Html $BodyHtml }
        foreach ($d in @($plan.Dropped | Where-Object { -not $_.Read })) { Write-Host ('   attachment left out: {0} -- the file is gone or cannot be read' -f (Split-Path $d.Path -Leaf)) }
        foreach ($d in @($plan.Dropped | Where-Object { $_.Read })) { Write-Host ('   attachment left out: {0} ({1} MB, ~{2} MB encoded; Microsoft Graph takes at most {3} MB in one mail) -- the file stays where it is' -f (Split-Path $d.Path -Leaf), $d.DiskMb, $d.EncodedMb, [Math]::Round($plan.MaxMb, 1)) }
        $att = @(); foreach ($p in $plan.Include) { $att += @{ Name = (Split-Path $p -Leaf); ContentType = (Get-SIMailContentType $p); Bytes = [IO.File]::ReadAllBytes($p) } }
        $body = New-SIGraphSendMailBody -To $to -Cc $Cc -Subject $Subject -BodyHtml $BodyHtml -Priority $Priority -Attachments $att
        if (-not $Http) { $Http = { param($u, $t, $b) Invoke-SIMailHttp -Uri $u -Token $t -Body $b } }
        if (-not $TokenProvider) { $TokenProvider = { param($fresh) if ($fresh) { Get-SIMailGraphToken -Fresh } else { Get-SIMailGraphToken } } }
        Write-Host ("Sending mail (shared mailbox {0}) to {1} with subject '{2}'" -f $Settings.SharedMailbox, ($to -join ', '), $Subject)
        try {
            $resp = Send-SIMailGraphRequest -Http $Http -TokenProvider $TokenProvider -Uri ('https://graph.microsoft.com/v1.0/users/{0}/sendMail' -f [uri]::EscapeDataString([string]$Settings.SharedMailbox)) -Body $body
        } catch {
            $why = Get-SIMailFailureText $_.Exception
            if ($why -notmatch '^the sign-in failed' -and (Test-SIMailAnswerLost $why)) { $res.Doubt = $true; return (& $fail ('it is not known if the mail arrived: Microsoft Graph did not answer after it was handed over (' + $why + ')')) }
            return (& $fail ('Microsoft Graph could not be reached: ' + $why))
        }
        if ([int]$resp.StatusCode -eq 202) { $res.Sent = $true; $res.Delivered = @(@($to) + @($Cc) | Where-Object { "$_".Trim() }); return [pscustomobject]$res }
        $e = Get-SIMailGraphError -Body ([string]$resp.Body)
        $hint = if ([int]$resp.StatusCode -eq 403) { ' -- SecurityInsight may not send as this mailbox (Exchange role assignment)' } elseif ([int]$resp.StatusCode -eq 413) { ' -- the mail is too large for Microsoft Graph' } else { '' }
        $script:SIMailRestrictionCache.Clear()
        # the status with its name ('403 (Forbidden)'), so the heartbeat's error class reads it (#719: Mail.lastErrorCode)
        $sc = [int]$resp.StatusCode; $scName = ''; try { $scName = ' ({0})' -f ([System.Net.HttpStatusCode]$sc) } catch { $scName = '' }
        return (& $fail ('Microsoft Graph answered {0}{1} {2}: {3}{4}' -f $sc, $scName, $e.Code, $e.Message, $hint))
    }

    # smtp -- the Risk Analysis transports (RA-Mail.ps1), the one place that talks SMTP
    if (-not (Get-Command -Name Send-MailAnonymous -ErrorAction SilentlyContinue)) {
        $ra = [IO.Path]::Combine($script:SIMailTransportRoot, 'engine', 'risk-analysis', '_shared', 'RA-Mail.ps1')
        if (Test-Path -LiteralPath $ra) { . $ra }
    }
    if (-not (Get-Command -Name Send-MailAnonymous -ErrorAction SilentlyContinue)) { return (& $fail 'the SMTP transports (RA-Mail.ps1) are not available') }
    $plan = Get-SIMailAttachmentPlan -Paths $Attachments -MaxMb ([double]$Settings.MaxAttachmentMb)
    $res.Dropped = @($plan.Dropped)
    foreach ($d in $plan.Dropped) { Write-Host ('   attachment left out: {0} -- {1}' -f (Split-Path $d.Path -Leaf), $(if ($d.Read) { 'the mail would be too large' } else { 'the file is gone or cannot be read' })) }
    $BodyHtml = Add-SIMailNotAttachedNote -BodyHtml $BodyHtml -Dropped $plan.Dropped; if (@($plan.Dropped).Count) { $res.Text = ConvertTo-SIMailText -Html $BodyHtml }
    # what the mail server said: some addresses refused while the others have the mail = sent, with the refused ones named; the
    # connection broke while the mail was handed over = in doubt. $true = said here, nothing else to say.
    $global:SI_MailSmtpErrors = $null
    $smtpSaid = { param($errors, [string]$text)
        $refused = @(Get-SIMailSmtpRefused -Errors $errors)
        $taken = @($to | Where-Object { $refused -notcontains $_ })
        if ($refused.Count -and $taken.Count) {
            $res.Sent = $true; $res.Delivered = $taken; $res.Refused = @($to | Where-Object { $refused -contains $_ })
            Write-Host ('   warning: the mail server refused the address {0} -- the others have the mail' -f ($res.Refused -join ', ')); return $true
        }
        # the line broke while the text was still being written: the server never had the whole mail, so it is not sent
        if ($text -match '(?i)unable to write data to the transport') { return $false }
        if (-not $refused.Count -and (Test-SIMailAnswerLost $text)) { $res.Doubt = $true; $res.Error = 'it is not known if the mail arrived: the mail server did not answer after it was handed over (' + $text + ')'; Write-Host ('   ' + $res.Error); return $true }
        $false
    }
    $smtpArgs = @{ SmtpServer = [string]$Settings.Server; Port = [int]$Settings.Port; UseSsl = [bool]$Settings.UseSsl; From = [string]$Settings.From; To = $to; Subject = $Subject; BodyHtml = $BodyHtml; Priority = $Priority }
    if (@($plan.Include).Count) { $smtpArgs.Attachments = @($plan.Include) }
    if ($Settings.Anonymous) {
        $out = @(Send-MailAnonymous @smtpArgs)
        $lines = @($out | Where-Object { $_ -isnot [bool] } | ForEach-Object { [string]$_ })
        foreach ($l in $lines) { Write-Host $l }
        $verdict = @($out | Where-Object { $_ -is [bool] }) | Select-Object -Last 1
        if (-not $verdict) {
            $errs = @($global:SI_MailSmtpErrors | Where-Object { $_ })
            if ($errs.Count -and (& $smtpSaid $errs (@($errs | ForEach-Object { Get-SIMailFailureText $(if ($_ -is [System.Management.Automation.ErrorRecord]) { $_.Exception } else { $_ }) }) -join ' | '))) { return [pscustomobject]$res }
            $detail = @($lines | Where-Object { $_ -match 'FAILED|Message\s*:|StatusCode|InnerException' } | ForEach-Object { $_.Trim() }) -join ' | '
            if (-not $detail) { $detail = 'the relay did not accept the message' }
            $res.Error = $detail; return [pscustomobject]$res
        }
        $res.Sent = $true; $res.Delivered = @($to); return [pscustomobject]$res
    }
    try {
        $smtpArgs.Credential = New-Object System.Management.Automation.PSCredential ([string]$Settings.User, (ConvertTo-SecureString ([string]$Settings.Password) -AsPlainText -Force))
        $out = @(Send-MailSecure @smtpArgs -ErrorAction Stop)
        foreach ($l in $out) { Write-Host ([string]$l) }
        $res.Sent = $true; $res.Delivered = @($to)
    } catch {
        if (& $smtpSaid @($_) (Get-SIMailFailureText $_.Exception)) { return [pscustomobject]$res }
        $m = $_.Exception.Message
        if ($_.Exception.InnerException) { $m += ' (' + $_.Exception.InnerException.Message + ')' }
        $res.Error = $m
    }
    [pscustomobject]$res
    } finally {
        # #574: the PDF's temp copy goes once the mail is handed over (sent or not)
        if ($pdfPath) { Remove-Item -LiteralPath (Split-Path -Parent $pdfPath) -Recurse -Force -ErrorAction SilentlyContinue }
        $global:SI_MailLastOutcome = [pscustomobject]@{ Sent = [bool]$res.Sent; Delivered = @($res.Delivered); Refused = @($res.Refused); Doubt = [bool]$res.Doubt; Error = [string]$res.Error }
        # #719: every send leaves its outcome for the heartbeat (cfg.InstallState 'MailLastSent' / 'MailLastFailed'); never fails a mail
        try { $recInv = Get-SIMailSendRecordInvoke; if ($recInv) { $null = Write-SIMailSendRecord -Invoke $recInv -Sent ([bool]$res.Sent) -ErrorText ([string]$res.Error) -Mode $mode -From $(if ($Settings) { [string]$Settings.From } else { '' }) } } catch { }
    }
}
