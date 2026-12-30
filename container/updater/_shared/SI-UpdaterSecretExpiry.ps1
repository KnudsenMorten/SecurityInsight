#Requires -Version 5.1
<#
    caj-si-updater -- A SECRET IN THE INSTALL'S KEY VAULT HAS AN END DATE ONLY WHEN WHAT IT HOLDS REALLY ENDS ON THAT DATE (3.1.122,
    framework SECRET-EXPIRY-1). Loaded by Start-SIUpdater.ps1 when present; run once, at the end of an update run.

    THE FIRST PART IS SHARED: Set-SISecretExpiry knows no product. It takes a REST seam, a vault and a table of rules, needs no
    other file and no module. Another product takes this file and gives its own table (Get-SISecretExpiryRules is SecurityInsight's:
    the names and the rules, in one place).

    WHAT IS WRITTEN: the end date only -- PATCH /secrets/<name>/<version> with { attributes: { exp } } on the version that is
    there (Microsoft Learn, Key Vault REST "Update Secret": the value cannot be changed by it, and what the request does not name stays as
    it is). Never a value, never a new version. The date switches nothing off: Key Vault goes on giving out a secret past its
    date (Microsoft Learn, "About secrets"), and no code of the product refuses one for its date.

    THE KINDS OF RULE:
      content      the end of what the secret HOLDS (a licence with its grace days, a certificate), and it follows it: read on every
                   run, set when it is missing or differs. What cannot be read gets no date, and the log says so.
      credential   a value the customer saved. SecurityInsight does not know when it ends, so it NEVER sets a date. A date the
                   customer set himself is never changed; the web app reminds him of it.
      none         no expiry by design: it has no end (the install key, the request tokens, the install id, the state records). Never read,
                   never written.
    A date is never made up, and never moved forward (docs/DESIGN.md names every secret without a date and why). A name in no rule is not
    touched. A secret of a Key Vault certificate (managed) has the certificate's own date. A disabled secret is not touched.

    THE RIGHT: secrets/list, secrets/get and secrets/set on the vault -- the updater's "Key Vault Secrets Officer" holds them. Refused =
    ONE result (MissingRight), no further call, never an error for the run.
#>

$script:SISecretExpiryApi = '7.4'
$script:SISecretExpiryOwnType = 'SecurityInsight: '   # the content type of a secret stored by the hand-over ('SecurityInsight: <setting>')

function Get-SISecretExpiryRules {
    <# PURE. SecurityInsight's table: Key, Kind, Names (exact) and Prefixes. Other products give their own. #>
    @(
        [pscustomobject]@{ Key = 'licence'; Kind = 'content'; Names = @('SI-License', 'SI-License-Previous'); Prefixes = @() }
        [pscustomobject]@{ Key = 'certificate'; Kind = 'content'; Names = @('customer-trust-ca'); Prefixes = @() }
        [pscustomobject]@{ Key = 'none'; Kind = 'none'; Names = @('SI-Invardia-InstallKey', 'SI-LicenceRequest-PullToken', 'SI-LicencePull-PullToken', 'SI-InstallId', 'SI-Update-State', 'SI-LicenceRequest-State', 'SI-LicenceRequest-Notice', 'SI-Release-Images', 'SI-Invardia-UpdateRun'); Prefixes = @() }
        [pscustomobject]@{ Key = 'credential'; Kind = 'credential'; Names = @('SI-SPN-Secret', 'SecurityInsight-Secret'); Prefixes = @('SI-OpenAI-', 'SI-Smtp-', 'SI-Shodan-', 'SI-ServiceNow-', 'SI-Connector-') }
    )
}

function ConvertTo-SISecretExpiryUnix {
    <# PURE. A UTC time as whole seconds since 1970 (Key Vault's date form). #>
    param([Parameter(Mandatory)][datetime]$Time)
    [long][Math]::Floor(([datetime]::SpecifyKind($Time, [DateTimeKind]::Utc) - [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)).TotalSeconds)
}

function ConvertFrom-SISecretExpiryUnix {
    <# PURE. Key Vault's seconds since 1970 -> a UTC time; $null when there is none. #>
    param([AllowNull()]$Seconds)
    $n = [long]0
    if ($null -eq $Seconds -or -not [long]::TryParse("$Seconds", [ref]$n) -or $n -le 0) { return $null }
    try { [datetime]::new(1970, 1, 1, 0, 0, 0, [DateTimeKind]::Utc).AddSeconds($n) } catch { $null }
}

function Find-SISecretExpiryRule {
    <# PURE. The rule of a secret name: an exact name first, then a prefix; $null = the product has no rule for it. #>
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][object[]]$Rules)
    foreach ($q in $Rules) { if (@($q.Names) -icontains $Name) { return $q } }
    foreach ($q in $Rules) { foreach ($p in @($q.Prefixes)) { if ($p -and $Name.StartsWith([string]$p, [StringComparison]::OrdinalIgnoreCase)) { return $q } } }
    $null
}

function Get-SICertificateTextEnd {
    <# PURE. The end date (UTC) of the certificates in a PEM text: the EARLIEST one; $null when there is none, or one cannot be read. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    $end = $null
    $blocks = [regex]::Matches("$Text", '(?s)-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----')
    if (-not $blocks.Count -or $blocks.Count -ne [regex]::Matches("$Text", '-----BEGIN ').Count) { return $null }
    foreach ($b in $blocks) {
        try {
            $der = [Convert]::FromBase64String(($b.Groups[1].Value -replace '\s', ''))
            $x = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (, [byte[]]$der)
            $to = $x.NotAfter.ToUniversalTime(); $x.Dispose()
        } catch { return $null }
        if ($null -eq $end -or $to -lt $end) { $end = $to }
    }
    $end
}

function Invoke-SISecretExpiryCall {
    <# One Key Vault call through the seam. Never throws: @{ Status; Json }. #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [string]$Method = 'GET', [Parameter(Mandatory)][string]$Uri, $Body)
    $b = if ($null -ne $Body) { ConvertTo-Json -InputObject $Body -Depth 5 -Compress } else { $null }
    $a = $null
    try { $a = & $Rest $Method $Uri $b 'https://vault.azure.net/' @{ 'Content-Type' = 'application/json' } } catch { $a = $null }
    $st = 0; $j = $null
    if ($a) { try { $st = [int]$a.Status } catch { $st = 0 }; try { if ("$($a.Body)".Trim()) { $j = "$($a.Body)" | ConvertFrom-Json -ErrorAction Stop } } catch { $j = $null } }
    [pscustomobject]@{ Status = $st; Json = $j }
}

function Set-SISecretExpiry {
    <#
        THE SHARED FUNCTION. Gives the secrets of -Rules in vault -VaultName whose content really ends that end date (see the top of
        this file). Never throws.
        -ReadEnd: rule Key -> { param($Text) } that gives the end (UTC) of what a 'content' secret holds, $null = not readable.
        -ChosenNames: secret names the customer chose in the settings -- credentials too, whatever they are called.
        Returns @{ Lines; Set (how many dates were written); MissingRight; Read (the vault was listed to its end); Dates (credential
        name -> the end date the customer gave it, UTC) }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [Parameter(Mandatory)][string]$VaultName, [Parameter(Mandatory)][object[]]$Rules,
          [hashtable]$ReadEnd = @{}, [AllowEmptyCollection()][string[]]$ChosenNames = @())
    $o = [pscustomobject]@{ Lines = (New-Object System.Collections.Generic.List[string]); Set = 0; MissingRight = $false; Read = $false; Dates = [ordered]@{} }
    try {
        $root = 'https://{0}.vault.azure.net/' -f $VaultName
        $items = New-Object System.Collections.Generic.List[object]
        $next = '{0}secrets?api-version={1}' -f $root, $script:SISecretExpiryApi
        $asked = New-Object 'System.Collections.Generic.HashSet[string]'
        for ($page = 0; $next -and $page -lt 200; $page++) {
            if (-not $asked.Add($next)) { $o.Lines.Add('the secrets of the vault could not be listed whole (the same next page was given twice) -- the next run looks again'); return $o }
            $l = Invoke-SISecretExpiryCall -Rest $Rest -Uri $next
            if ($l.Status -in @(401, 403)) { $o.MissingRight = $true; $o.Lines.Add(('the secrets of the vault may not be listed (HTTP {0}) -- no end date was set' -f $l.Status)); return $o }
            if ($l.Status -lt 200 -or $l.Status -ge 300 -or -not $l.Json) { $o.Lines.Add(('the secrets of the vault could not be listed (HTTP {0}) -- the next run looks again' -f $l.Status)); return $o }
            foreach ($i in @($l.Json.value | Where-Object { $_ })) { $items.Add($i) }
            $next = [string]$l.Json.nextLink
            if ($next) { $nu = $null; if (-not [Uri]::TryCreate($next, [UriKind]::Absolute, [ref]$nu) -or $nu.Scheme -ne 'https' -or $nu.UserInfo -or $nu.Host -ne ([Uri]$root).Host) { $o.Lines.Add('the secrets of the vault could not be listed whole (the vault named a next part at another address) -- the next run looks again'); return $o } }   # only ever this vault
        }
        foreach ($i in $items) {
            $name = ([string]$i.id).TrimEnd('/').Split('/')[-1]
            if ($name -notmatch '^[0-9A-Za-z-]{1,127}$' -or $i.managed -or ($i.attributes -and $i.attributes.enabled -eq $false)) { continue }
            $rule = Find-SISecretExpiryRule -Name $name -Rules $Rules
            $kind = if ($rule) { $rule.Kind } elseif (@($ChosenNames) -icontains $name -or "$($i.contentType)".StartsWith($script:SISecretExpiryOwnType, [StringComparison]::Ordinal)) { 'credential' } else { 'none' }
            if ($kind -eq 'credential') {
                # only reported: the customer's own date, for the reminder in the web app
                $has = ConvertFrom-SISecretExpiryUnix $(if ($i.attributes) { $i.attributes.exp } else { $null })
                if ($has) { $o.Dates[$name] = $has }
                continue
            }
            if ($kind -ne 'content') { continue }
            # its end is in its value, so it is read on every run
            $g = Invoke-SISecretExpiryCall -Rest $Rest -Uri ('{0}secrets/{1}?api-version={2}' -f $root, $name, $script:SISecretExpiryApi)
            if ($g.Status -in @(401, 403)) { $o.MissingRight = $true; $o.Lines.Add(('{0} may not be read (HTTP {1}) -- no further end date was set' -f $name, $g.Status)); return $o }
            $ver = if ($g.Json) { ([string]$g.Json.id).TrimEnd('/').Split('/')[-1] } else { '' }
            if ($g.Status -lt 200 -or $g.Status -ge 300 -or $ver -notmatch '^[0-9A-Za-z]{1,64}$' -or $ver -ieq $name) { $o.Lines.Add(('{0} could not be read (HTTP {1}) -- the next run looks again' -f $name, $g.Status)); continue }
            $text = [string]$g.Json.value
            $has = ConvertFrom-SISecretExpiryUnix $(if ($g.Json.attributes) { $g.Json.attributes.exp } else { $null })   # of the version that is there now
            $g = $null
            if ($text.Trim() -in @('', '-')) { continue }   # a cleared secret holds nothing that could end
            $end = $null
            if ($ReadEnd[$rule.Key]) { try { $end = & $ReadEnd[$rule.Key] $text } catch { $end = $null } }
            $text = $null
            if ($end -isnot [datetime]) { $o.Lines.Add(('{0}: its end could not be read from it -- it gets no end date' -f $name)); continue }
            if ($has -and [Math]::Abs(($has - $end).TotalSeconds) -lt 1) { continue }
            $p = Invoke-SISecretExpiryCall -Rest $Rest -Method PATCH -Uri ('{0}secrets/{1}/{2}?api-version={3}' -f $root, $name, $ver, $script:SISecretExpiryApi) -Body ([ordered]@{ attributes = [ordered]@{ exp = (ConvertTo-SISecretExpiryUnix $end) } })
            if ($p.Status -in @(401, 403)) { $o.MissingRight = $true; $o.Lines.Add(('the end date of {0} may not be set (HTTP {1}) -- no further one was tried' -f $name, $p.Status)); return $o }
            if ($p.Status -lt 200 -or $p.Status -ge 300) { $o.Lines.Add(('the end date of {0} was not set (HTTP {1}) -- the next run tries again' -f $name, $p.Status)); continue }
            $o.Set++
            $o.Lines.Add(('{0} has the end date {1:yyyy-MM-dd}' -f $name, $end))
        }
        $o.Read = -not $next
    } catch { $o.Lines.Add(('the end dates were not completed ({0}) -- the next run looks again' -f ("$($_.Exception.Message)" -split "`n")[0])) }
    $o
}

# =====================================================================================================================
#  SECURITYINSIGHT'S STEP
# =====================================================================================================================
function Get-SILicenceTextEnd {
    <# The end (UTC) of the licence in a SI-License secret: the end of its last grace day (until then it works), also of one that has
       ended; $null when it is no licence with a good signature. (Get-SILicense, engine\SI-FeatureCatalog.ps1 -- loaded by the step.) #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not "$Text".Trim() -or -not (Get-Command -Name Get-SILicense -ErrorAction SilentlyContinue)) { return $null }
    $lic = Get-SILicense -SecretText $Text
    if (-not $lic -or "$($lic.Status)" -notin @('Valid', 'Grace', 'Expired', 'NotYetValid') -or -not ($lic.GraceUntil -is [datetime])) { return $null }
    [datetime]::SpecifyKind($lic.GraceUntil.Date.AddDays(1), [DateTimeKind]::Utc)
}

function ConvertTo-SISecretDatesValue {
    <# PURE. cfg.InstallState 'SecretDates', which the web app reads beside a credential: { "<secret name>": "<end date, ISO UTC>" }. #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Dates)
    $m = [ordered]@{}
    foreach ($k in @($Dates.Keys)) { $m[[string]$k] = ([datetime]$Dates[$k]).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
    ConvertTo-Json -InputObject $m -Compress
}

function Invoke-SIUpdaterSecretDates {
    <#
        The step of an update run, at its end (so a licence stored by this run is dated by this run). Only the install's own vault
        (-KeyVault): in another vault named on the Settings page nothing is dated. A missing right = ONE customer
        action (kv-403) with the setup command, never a failed update. Never throws; returns Set-SISecretExpiry's result.
    #>
    param([Parameter(Mandatory)][scriptblock]$Rest, [AllowEmptyString()][string]$KeyVault, $Store, $Settings, [string]$SubscriptionId, [string]$ResourceGroup,
          [AllowEmptyString()][string]$SIRoot, [scriptblock]$Log = { param($m) })
    try {
        if (-not "$KeyVault".Trim()) { return $null }
        if (-not (Get-Command -Name Get-SILicense -ErrorAction SilentlyContinue) -and "$SIRoot".Trim()) {
            $cat = [IO.Path]::Combine($SIRoot, 'engine', 'SI-FeatureCatalog.ps1')
            if (Test-Path -LiteralPath $cat) { . $cat }
        }
        $chosen = @(); if ($Settings -and $Settings.Secrets) { $chosen = @($Settings.Secrets.Values | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -Unique) }
        $x = Set-SISecretExpiry -Rest $Rest -VaultName $KeyVault -Rules @(Get-SISecretExpiryRules) -ChosenNames $chosen `
                 -ReadEnd @{ licence = { param($Text) Get-SILicenceTextEnd -Text $Text }; certificate = { param($Text) Get-SICertificateTextEnd -Text $Text } }
        foreach ($t in $x.Lines) { & $Log ('secret end dates: {0}' -f $t) }
        if ($Store -and (Get-Command -Name Get-SIUpdaterSecretVault -ErrorAction SilentlyContinue)) {
            $other = Get-SIUpdaterSecretVault -Store $Store -UpdaterVault $KeyVault
            if ($other -and $other -ine $KeyVault) { & $Log ('secret end dates: the secrets in the Key Vault {0}, named on the Settings page, are left as they are' -f $other) }
        }
        if ($x.MissingRight) {
            $cmd = if (Get-Command -Name Get-SIHandoverSetupCommand -ErrorAction SilentlyContinue) { ' Command: ' + (Get-SIHandoverSetupCommand -SubscriptionId $SubscriptionId -ResourceGroup $ResourceGroup) } else { '' }
            $say = 'The updater may not set the end dates of SecurityInsight''s secrets in your Key Vault yet. Everything else works. Run the updater setup again with its role grants.' + $cmd
            & $Log ('secret end dates: NOTE {0}' -f $say)
            if (Get-Command -Name Add-SIUpdaterCustomerAction -ErrorAction SilentlyContinue) { Add-SIUpdaterCustomerAction -Step 'secret-handover' -Text $say -Class 'kv-403' }
        }
        # the dates the web app shows beside a credential: names and dates, never a value; only from a vault that was read to its end
        if ($Store -and $x.Read) { $null = Save-SIUpdaterInstallStateValue -Store $Store -Name 'SecretDates' -Value (ConvertTo-SISecretDatesValue -Dates $x.Dates) }
        $x
    } catch { & $Log ('secret end dates: WARNING {0}' -f ("$($_.Exception.Message)" -split "`n")[0]); $null }
}
