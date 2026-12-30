#Requires -Version 5.1
#######################################################################################################
#  SecurityInsight - Risk Analysis engine
#  #690 (37): a Log Analytics partial answer read for what it says, and a result too large for one answer read in parts.
#  Loaded by RA-LogAnalyticsQuery.ps1 (which uses the verdict) and by RA-ProfileAugment.ps1 / RA-GraphHunting.ps1 (which
#  read through Invoke-LogAnalyticsKqlQueryParted), each guarded, so every file still loads on its own (tests).
#  PowerShell 5.1-safe: no ternary, no null-conditional.
#######################################################################################################
# a Summary report read in parts is put together again by the merge the slices use (pure functions, no I/O)
if (-not (Get-Command -Name Merge-RASummaryBucketRows -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'RA-SummaryBucketMerge.ps1') }

# 3.1.121: a report's own query that builds the whole CI lookup (its own file, its own test)
if (-not (Get-Command -Name Invoke-RALaReportRead -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'RA-LaCiSplit.ps1') }

# ---------------------------------------------------------------------------------------------------------------------
# #690 (37) -- A PARTIAL ANSWER FROM LOG ANALYTICS, READ FOR WHAT IT SAYS; A RESULT TOO LARGE FOR ONE ANSWER, READ IN PARTS.
# ---------------------------------------------------------------------------------------------------------------------
function Get-RALaPartialVerdict {
    <#
        PURE. What a Log Analytics partial answer (the "error" object of an HTTP 200 answer) says. Its LEAVES (the innermost
        error objects, under details[] / innererror) carry the real cause; the outer ones are generic ("There were some errors
        when processing your query." / "Something went wrong processing your query on the server."). Returns
        @{ Kind; Code; Detail; Tables }:
          Unresolved -- every leaf is "Failed to resolve table or column expression named 'SI_..._CL'": a `union isfuzzy=true`
                        leg over a SecurityInsight table this workspace does not have (proven on internal Log Analytics
                        2026-10-15: PartialError, innererror severity Warning, the other legs' rows in the answer). The
                        answer is the WHOLE result -- the missing table has no rows. Tables = the names. The same for Entra's
                        own logs (AuditLogs, SigninLogs, AADNonInteractiveUserSignInLogs), which are there only when the customer
                        sends them: a report reads them as a leg it can do without.
          Limit      -- a leaf (or the error) names a limit: a result over the row / size limit, a part that ran out of time
                        or memory. The answer is short: the slice is made smaller / the read is cut into parts.
          Other      -- anything else. The answer is short and the cause is not one a smaller slice fixes.
    #>
    param([AllowNull()][object]$ErrorObject)
    $leaves = New-Object System.Collections.Generic.List[string]
    $all = New-Object System.Collections.Generic.List[string]
    $codes = New-Object System.Collections.Generic.List[string]
    $get = {
        param($o, $n)
        if ($null -eq $o) { return $null }
        if ($o -is [System.Collections.IDictionary]) { if ($o.Contains($n)) { return $o[$n] }; return $null }
        $p = $o.PSObject.Properties[$n]; if ($p) { return $p.Value }; return $null
    }
    $stack = New-Object System.Collections.Stack
    if ($null -ne $ErrorObject -and $ErrorObject -isnot [string]) { $stack.Push($ErrorObject) }
    $visited = 0
    while ($stack.Count -gt 0 -and $visited -lt 256) {
        $o = $stack.Pop(); $visited++
        if ($null -eq $o -or $o -is [string]) { continue }
        $m = [string](& $get $o 'message'); $c = [string](& $get $o 'code')
        if ($c -and $codes.Count -lt 3 -and -not $codes.Contains($c)) { $codes.Add($c) }
        if ($m) { $all.Add($m) }
        $children = New-Object System.Collections.Generic.List[object]
        $ie = & $get $o 'innererror'; if ($null -ne $ie -and $ie -isnot [string]) { $children.Add($ie) }
        $ds = & $get $o 'details'
        if ($null -ne $ds) { foreach ($d in @($ds)) { if ($null -ne $d -and $d -isnot [string]) { $children.Add($d) } } }
        if ($children.Count -eq 0) { if ($m) { $leaves.Add($m) } }
        else { for ($i = $children.Count - 1; $i -ge 0; $i--) { $stack.Push($children[$i]) } }
    }
    if ($null -ne $ErrorObject -and $ErrorObject -is [string]) { $leaves.Add([string]$ErrorObject); $all.Add([string]$ErrorObject) }
    $generic = '^(There were some errors when processing your query\.?|Something went wrong processing your query on the server\.?)$'
    $specific = @($all | Where-Object { $_ -notmatch $generic } | Select-Object -Unique)
    $detail = (@($specific) -join '; ')
    if (-not $detail) { $detail = (@($all | Select-Object -Unique) -join '; ') }
    if ($detail.Length -gt 400) { $detail = $detail.Substring(0, 400) + '...' }
    $code = (@($codes) -join '/')
    # a 'union' leaf says "table expression", a 'where' leaf "table or column expression" (both: the table is not there)
    $rx = "Failed to resolve table (?:or column )?expression named '(?<t>SI_[A-Za-z0-9_]+_CL|AuditLogs|SigninLogs|AADNonInteractiveUserSignInLogs)'"
    $tables = New-Object System.Collections.Generic.List[string]
    $leafSpecific = @($leaves | Where-Object { $_ -notmatch $generic })
    $allResolve = ($leafSpecific.Count -gt 0)
    foreach ($l in $leafSpecific) {
        $mm = [regex]::Match($l, $rx)
        if (-not $mm.Success) { $allResolve = $false; break }
        if (-not $tables.Contains($mm.Groups['t'].Value)) { $tables.Add($mm.Groups['t'].Value) }
    }
    if ($allResolve) { return @{ Kind = 'Unresolved'; Code = $code; Detail = $detail; Tables = $tables.ToArray() } }
    $limitRx = '(?i)limit|exceeded|too large|E_QUERY_RESULT_SET_TOO_LARGE|timed out|timeout|E_RUNAWAY|out of memory|memory|truncat|cancell?ed|preempted'
    if (@($all | Where-Object { $_ -match $limitRx }).Count -gt 0) { return @{ Kind = 'Limit'; Code = $code; Detail = $detail; Tables = @() } }
    return @{ Kind = 'Other'; Code = $code; Detail = $detail; Tables = @() }
}

function New-RALaPartialError {
    <# The error a refused partial answer becomes. Limit: worded "Query execution has exceeded the allowed limits" -- the
       text the bucket logic makes the slice SMALLER on (Test-IsBucketOverflowError). Other: the service's own words, never
       that text (a smaller slice does not fix it). Marked in its Data: SIRALaPartial = the kind, SIRALaPartialRows = the
       rows the short answer held (what Invoke-RALaPartedRead measures). #>
    param([Parameter(Mandatory)][hashtable]$Verdict, [long]$Rows = 0)
    $msg = if ($Verdict.Kind -eq 'Limit') {
        "Log Analytics returned a PARTIAL answer ({0}: {1}) -- Query execution has exceeded the allowed limits; the rows it returned are not the whole result" -f $Verdict.Code, $Verdict.Detail
    } else {
        "Log Analytics returned a PARTIAL answer ({0}: {1}) -- the rows it returned are not the whole result" -f $Verdict.Code, $Verdict.Detail
    }
    $ex = New-Object System.InvalidOperationException($msg)
    $ex.Data['SIRALaPartial'] = [string]$Verdict.Kind
    $ex.Data['SIRALaPartialRows'] = [long]$Rows
    return $ex
}

function Write-RALaUnresolvedNote {
    <# Once per table and run: the table a query reads where it exists is not in this workspace -- read as no rows. #>
    param([string[]]$Tables = @())
    if (-not $script:_RALaUnresolvedSaid) { $script:_RALaUnresolvedSaid = @{} }
    foreach ($t in @($Tables)) {
        if (-not $t -or $script:_RALaUnresolvedSaid.ContainsKey($t)) { continue }
        $script:_RALaUnresolvedSaid[$t] = $true
        if (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) {
            Write-Info ("{0} does not exist in Log Analytics yet -- the queries that read it where it exists read it as no rows" -f $t)
        }
    }
}

function Test-RALaLimitPartialError {
    <# PURE. True for a partial answer refused as too large (New-RALaPartialError, kind Limit), as an ErrorRecord, an
       exception or its text. #>
    param([AllowNull()][object]$Err)
    if ($null -eq $Err) { return $false }
    $ex = $null
    if ($Err -is [System.Management.Automation.ErrorRecord]) { $ex = $Err.Exception } elseif ($Err -is [System.Exception]) { $ex = $Err }
    while ($null -ne $ex) {
        if ($ex.Data -and $ex.Data.Contains('SIRALaPartial')) { return ([string]$ex.Data['SIRALaPartial'] -eq 'Limit') }
        $ex = $ex.InnerException
    }
    $msg = if ($Err -is [System.Management.Automation.ErrorRecord]) { [string]$Err.Exception.Message } else { [string]$Err }
    return ($msg -match 'Log Analytics returned a PARTIAL answer.*Query execution has exceeded the allowed limits')
}

function Get-RALaPartialRowCount {
    <# PURE. The rows the refused short answer held (-1 when not known). #>
    param([AllowNull()][object]$Err)
    $ex = $null
    if ($Err -is [System.Management.Automation.ErrorRecord]) { $ex = $Err.Exception } elseif ($Err -is [System.Exception]) { $ex = $Err }
    while ($null -ne $ex) {
        if ($ex.Data -and $ex.Data.Contains('SIRALaPartialRows')) { return [long]$ex.Data['SIRALaPartialRows'] }
        $ex = $ex.InnerException
    }
    return -1L
}

function Get-RALaQueryBody {
    <# PURE. The query without its trailing blank lines, comment lines and semicolon, so an operator can follow it. #>
    param([Parameter(Mandatory)][string]$Query)
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($l in ($Query -split "`r?`n")) { $lines.Add($l) }
    while ($lines.Count -gt 0) {
        $t = $lines[$lines.Count - 1].Trim()
        if ($t -eq '' -or $t.StartsWith('//')) { $lines.RemoveAt($lines.Count - 1); continue }
        if ($t.EndsWith(';')) { $lines[$lines.Count - 1] = $lines[$lines.Count - 1].TrimEnd().TrimEnd(';'); continue }
        break
    }
    return ($lines -join [Environment]::NewLine)
}

function Get-RALaPartQuery {
    <# PURE. Part -Part of -Parts of a query's RESULT: the query, then one filter on a hash of each whole result row. The
       parts are disjoint and together hold every row of the query (a row is in exactly one part). Trailing comment lines
       and semicolons are taken off first, so the filter follows the last tabular statement. #>
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][int]$Parts, [Parameter(Mandatory)][int]$Part)
    return ((Get-RALaQueryBody -Query $Query) + [Environment]::NewLine + ('| where abs(hash(tostring(pack_all())) % {0}) == {1}' -f $Parts, $Part))
}

# =====================================================================================================================
#  HOW A REPORT MAY BE CUT (3.1.121, 3.1.122). A report that counts over several assets, or joins one asset to another, may be
#  cut by its RESULT only, never at the assets it starts from; what it gets in parts is used only when it is shown to be equal
#  to the whole answer, otherwise the report is not complete in this run. So is every report not named below: a customer's own,
#  one without a name. The shipped reports below look at ONE asset per row: each asset is in exactly one part, so they are cut
#  at the assets. They are compared with the whole answer too: different = not complete; the whole can't be counted = the rows
#  are used, and the report is NOT VERIFIED in this run (nothing closes on it).
#  Their Summary reports are cut at the assets as well: they count those same rows per group, so a part's row is one share of a
#  group. The shares are put together again (Merge-RASummaryBucketRows) BEFORE they are compared and leave this file, so every
#  reader of a report gets whole groups: in slices or not, kept in memory or written to the database page by page.
# =====================================================================================================================
$script:RALaAssetCutReports = @(
    'Endpoint_ActiveCompromise_Detected_Detailed', 'Identity_AdminAccount_NeverUsed_Detailed', 'Identity_AdminAccount_OnPremSynced_Detailed',
    'Identity_AdNestedCriticalGroup_NoEntraRole_Detailed', 'Identity_BreakGlass_Anomaly_Detailed', 'Identity_BreakGlass_SignIn_Detected_Detailed',
    'Identity_Departed_AccountStillEnabled_Detailed', 'Identity_DisabledAccount_ActivePIMAssignment_Detailed', 'Identity_DisabledPrivilegedUser_Detailed',
    'Identity_DisabledUser_StillInCriticalGroup_Detailed', 'Identity_ExternalUser_PrivilegedRole_Detailed', 'Identity_GuestWithPrivilegedRole_Detailed',
    'Identity_HighMDIInvestigationPriority_Detailed', 'Identity_HighRiskFactorComposite4Plus_Detailed', 'Identity_HighValueTarget_MDIRisk_Detailed',
    'Identity_MultiTenant_HighPermission_SPN_Detailed', 'Identity_NewAccount_ImmediateTier0Role_Detailed', 'Identity_NoMFA_Detailed',
    'Identity_PasswordNeverExpires_Privileged_Detailed', 'Identity_PermanentPrivilegedRole_Detailed', 'Identity_PIM_DuplicateRoleAssignment_Detailed',
    'Identity_PIM_EligibleNeverActivated_Detailed', 'Identity_PrivilegedRole_PermanentNotEligible_Detailed', 'Identity_PrivilegedSPN_NoLogin180Days_Detailed',
    'Identity_PrivilegedUser_StalePassword_Detailed', 'Identity_ServiceAccount_InteractiveSignIn_Detailed', 'Identity_ServiceAccount_SignIn_NonTrustedLocation_Detailed',
    'Identity_ShadowAdmin_Detailed', 'Identity_SPN_AppRoleAssignmentWrite_Detailed', 'Identity_SPN_ExpiringCredentials_Detailed',
    'Identity_SPN_MailboxAccess_Detailed', 'Identity_SPN_MailboxImpersonation_Detailed', 'Identity_SPN_Orphan_NoOwner_Detailed',
    'Identity_SPN_OverCredentialed_Detailed', 'Identity_SPN_OwnerMismatch_Detailed', 'Identity_SPN_PrivilegedAccessWrite_Detailed',
    'Identity_SPN_RoleManagementWrite_Detailed', 'Identity_SPN_UnverifiedPublisher_HighPermission_Detailed', 'Identity_StaleGuest_NoLogin90Days_Detailed',
    'Identity_StaleUser_NoLogin180Days_Detailed', 'PublicIP_OpenPorts_Detailed', 'PublicIP_Vulnerabilities_Detailed')
$script:RALaAssetCutSummaries = @($script:RALaAssetCutReports | ForEach-Object { $_ -replace '_Detailed$', '_Summary' })

function Test-RALaOneAssetPerRow {
    <# PURE. Does this query, as it is sent, work on ONE asset at a time? After the asset block it uses _ciAsset once, in its last
       statement, and nothing there looks across rows: no summarize, top, distinct and the like outside a bracket, no value
       taken from a second read of the assets, no join that keeps one row of several. What can't be told answers no. #>
    param([AllowEmptyString()][AllowNull()][string]$Query = '')
    $mark = '//__SI_CI_ASSET_END__'
    $at = "$Query".IndexOf($mark)
    if ($at -lt 0) { return $false }
    # the texts and the comments out: a word in them is not an operator
    $t = [regex]::Replace("$Query".Substring($at + $mark.Length), '@"[^"]*"|"(?:\\.|[^"\\\r\n])*"|@''[^'']*''|''(?:\\.|[^''\\\r\n])*''|//[^\r\n]*', { param($m) if ($m.Value.StartsWith('//')) { '' } else { '""' } })
    if (([regex]::Matches($t, '\b_ciAsset\b')).Count -ne 1) { return $false }
    if ($t -match '\bSI_\w+_CL\b|\b_ci(?:Link|Peer)\b|\b(?:toscalar|materialize|externaldata|prev|next|row_number|row_cumsum|row_rank_dense|row_rank_min|row_window_session|cluster|workspace|table)\s*\(') { return $false }
    # the last statement, and what of it stands outside every bracket
    $last = "$(@($t.TrimEnd().TrimEnd(';') -split ';')[-1])"
    if ($last -notmatch '^\s*_ciAsset\b') { return $false }
    $depth = 0; $outer = New-Object System.Text.StringBuilder
    foreach ($c in $last.ToCharArray()) {
        if ($c -eq ')' -or $c -eq ']' -or $c -eq '}') { $depth--; if ($depth -lt 0) { return $false } }
        if ($depth -eq 0) { [void]$outer.Append($c) }
        if ($c -eq '(' -or $c -eq '[' -or $c -eq '{') { $depth++ }
    }
    if ($depth -ne 0) { return $false }
    foreach ($op in [regex]::Matches($outer.ToString(), '\|\s*([A-Za-z][\w-]*)')) {
        if ($op.Groups[1].Value -notin 'where', 'extend', 'project', 'project-away', 'project-rename', 'project-reorder', 'order', 'sort', 'mv-expand', 'mv-apply', 'join') { return $false }
    }
    foreach ($j in [regex]::Matches($last, '\|\s*join\b(?:\s+hint\.\S+)*(?:\s+kind\s*=\s*(\w+))?')) { if ($j.Groups[1].Value -notin 'leftouter', 'inner', 'leftsemi', 'leftanti') { return $false } }
    return $true
}

function Get-RALaAssetSummaryPlan {
    <# PURE. How the shares of a Summary report cut at the assets are put together again (Get-RASummaryMergePlan), or $null when
       that can't be done for this query as it is sent. It can when: what it counts is ONE asset per row
       (Test-RALaOneAssetPerRow up to its last summarize); after that summarize it only adds columns or sorts (the risk weights
       of the install included) -- a filter or a
       top there would judge a share of a group; it counts its issues in TotalIssues; and every column has a rule of the merge. #>
    param([AllowEmptyString()][AllowNull()][string]$Query = '')
    $mark = '//__SI_CI_ASSET_END__'
    $at = "$Query".IndexOf($mark)
    if ($at -lt 0) { return $null }
    # the texts and the comments blanked, every character in its place: a position here is the same position in the query
    $t = [regex]::Replace("$Query", '@"[^"]*"|"(?:\\.|[^"\\\r\n])*"|@''[^'']*''|''(?:\\.|[^''\\\r\n])*''|//[^\r\n]*', { param($m) ' ' * $m.Length })
    $sums = [regex]::Matches($t, '\|\s*summarize\b')
    if ($sums.Count -eq 0) { return $null }
    $cut = $sums[$sums.Count - 1].Index
    if ($cut -le $at) { return $null }
    # after the last summarize: extend and order only, and no further statement
    $depth = 0; $outer = New-Object System.Text.StringBuilder
    foreach ($c in $t.Substring($cut).TrimEnd().TrimEnd(';').ToCharArray()) {
        if ($c -eq ')' -or $c -eq ']' -or $c -eq '}') { $depth--; if ($depth -lt 0) { return $null } }
        if ($depth -eq 0) { [void]$outer.Append($c) }
        if ($c -eq '(' -or $c -eq '[' -or $c -eq '{') { $depth++ }
    }
    if ($depth -ne 0 -or $outer.ToString().Contains(';')) { return $null }
    foreach ($op in @([regex]::Matches($outer.ToString(), '\|\s*([A-Za-z][\w-]*)') | Select-Object -Skip 1)) { if ($op.Groups[1].Value -notin 'extend', 'order', 'sort', 'project-away') { return $null } }
    # (the risk weights take their own working columns off again; any other column may be one that is compared)
    if ($outer.ToString() -match '\|\s*project-away\b(?!\s+RF_W_\*\s*(?:\||$))') { return $null }
    # before it: the assets, one at a time
    $q = "$Query".Substring(0, $cut); $t = $t.Substring(0, $cut)
    # `let X = _ciAsset | ...;` with X only at the head of the last statement is that same chain in two pieces: read as one
    $semi = $t.LastIndexOf(';')
    if ($semi -gt $at) {
        $head = [regex]::Match($t.Substring($semi + 1), '^\s*([A-Za-z]\w*)\b')
        if ($head.Success) {
            $x = $head.Groups[1].Value
            $let = [regex]::Match($t.Substring($at), '\blet\s+' + $x + '\s*=\s*(_ciAsset\b[^;]*);')
            if ($let.Success -and ([regex]::Matches($t.Substring($at), '\b' + $x + '\b')).Count -eq 2) {
                $rest = $semi + 1 + $head.Length
                $body = $q.Substring($at + $let.Groups[1].Index, $let.Groups[1].Length)
                $q = $q.Substring(0, $at + $let.Index) + $q.Substring($at + $let.Index + $let.Length, $semi + 1 - ($at + $let.Index + $let.Length)) + "`n" + $body + "`n" + $q.Substring($rest)
            }
        }
    }
    if (-not (Test-RALaOneAssetPerRow -Query $q)) { return $null }
    $plan = Get-RASummaryMergePlan -Query "$Query"
    if ($null -eq $plan -or -not $plan.Agg.ContainsKey('TotalIssues') -or $plan.Agg['TotalIssues'].Kind -ne 'sum') { return $null }
    foreach ($d in $plan.Derived.Values) { if ($d.Kind -eq 'unknown') { return $null } }
    return $plan
}

function Test-RALaAssetCutReport {
    <# PURE. May this report be cut at the assets? One of the names above AND a query that is still of that kind -- a customer
       can put his own query under a shipped name. #>
    param([AllowEmptyString()][AllowNull()][string]$ReportName = '', [AllowEmptyString()][AllowNull()][string]$Query = '')
    if ([string]::IsNullOrWhiteSpace($ReportName)) { return $false }
    if ($ReportName.Trim() -in $script:RALaAssetCutSummaries) { return ($null -ne (Get-RALaAssetSummaryPlan -Query $Query)) }
    if ($ReportName.Trim() -notin $script:RALaAssetCutReports) { return $false }
    return (Test-RALaOneAssetPerRow -Query $Query)
}

# The reports of this run whose rows were read in parts and could not be compared with the whole answer: report -> why. The
# report's own verdict reads it (Complete-RAReportCompleteness); cleared when a report starts.
if ($null -eq $script:RALaUnverifiedReports) { $script:RALaUnverifiedReports = @{} }

function Clear-RALaUnverifiedReport {
    param([AllowEmptyString()][AllowNull()][string]$ReportName = '')
    if ($null -eq $script:RALaUnverifiedReports) { $script:RALaUnverifiedReports = @{} }
    if ("$ReportName".Trim()) { $script:RALaUnverifiedReports.Remove("$ReportName".Trim()) }
}

function Add-RALaUnverifiedReport {
    <# Keeps the FIRST reason of a report: a later part of the same report that was compared does not take it away. #>
    param([AllowEmptyString()][AllowNull()][string]$ReportName = '', [AllowEmptyString()][AllowNull()][string]$Why = '')
    if ($null -eq $script:RALaUnverifiedReports) { $script:RALaUnverifiedReports = @{} }
    $n = "$ReportName".Trim()
    if ($n -and "$Why".Trim() -and -not $script:RALaUnverifiedReports.ContainsKey($n)) { $script:RALaUnverifiedReports[$n] = "$Why".Trim() }
}

function Get-RALaUnverifiedReport {
    <# Why this report could not be compared with the whole answer in this run; '' = it was, or it was not read in parts. #>
    param([AllowEmptyString()][AllowNull()][string]$ReportName = '')
    $n = "$ReportName".Trim()
    if ($n -and $null -ne $script:RALaUnverifiedReports -and $script:RALaUnverifiedReports.ContainsKey($n)) { return [string]$script:RALaUnverifiedReports[$n] }
    return ''
}

function Test-RALaCountQuery {
    <# PURE. Is this the count of a report ('| count' as its last line, Get-RAReportCountKql)? One row: nothing to cut. #>
    param([Parameter(Mandatory)][string]$Query)
    return ((Get-RALaQueryBody -Query $Query) -match '(?:^|\n)\s*\|\s*count\s*$')
}

function Get-RALaReportKeyedQuery {
    <# PURE. A report's query with SICutKey on every row: a number made from what the row SAYS. The words of the row are sorted
       first, so a list that comes back in another order gives the same number; the columns a Summary report fills from any
       one of its rows (any(), arg_max with a tie) are left out of it: the four below, and those the query itself says so of. #>
    param([Parameter(Mandatory)][string]$Query)
    $drop = New-Object System.Collections.Generic.List[string]
    foreach ($c in 'RiskFactor_Probability_Detailed', 'RiskFactor_Probability_DetailedScore', 'RiskFactor_Consequence_Detailed', 'RiskFactorIds') { $drop.Add($c) }
    foreach ($m in [regex]::Matches($Query, '\b([A-Za-z_]\w*)\s*=\s*(?:take_any|take_anyif|any|anyif)\s*\(')) { if (-not $drop.Contains($m.Groups[1].Value)) { $drop.Add($m.Groups[1].Value) } }
    $words = 'extract_all(@"([^\s,;|\[\]{}""\\]+)", tostring(bag_remove_keys(pack_all(), dynamic(["' + ($drop.ToArray() -join '", "') + '"]))))'
    return ((Get-RALaQueryBody -Query $Query) + [Environment]::NewLine + ('| extend SICutKey = abs(hash(tostring(array_sort_asc({0}))) % 1000000007)' -f $words))
}

function Get-RALaReportPartQuery {
    <# PURE. Part -Part of -Parts of a report's RESULT, by SICutKey: every row is in exactly one part, also when a list in it
       comes back in another order at the next question. #>
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][int]$Parts, [Parameter(Mandatory)][int]$Part)
    return ((Get-RALaReportKeyedQuery -Query $Query) + [Environment]::NewLine + ('| where SICutKey % {0} == {1}' -f $Parts, $Part))
}

# the three numbers of a report's rows (its query with SICutKey before it): the whole result here, one request in RA-LaCiSplit.ps1
$script:RALaReportCheckLine = '| summarize SIRows = count(), SITiered = countif(isnotempty(tostring(column_ifexists("CriticalityTier", "")))), SIKeySum = sum(SICutKey)'

function Get-RALaReportCheckQuery {
    <# PURE. What the parts are compared with, in one row over the whole result: the rows, the rows with a tier, the sum of
       SICutKey (one row lost and another twice leaves the count equal, never the sum). #>
    param([Parameter(Mandatory)][string]$Query)
    return ((Get-RALaReportKeyedQuery -Query $Query) + [Environment]::NewLine + $script:RALaReportCheckLine)
}

function Get-RALaSummaryCheckQuery {
    <# PURE. What a Summary report put together from its shares is compared with, in one row over the whole result: the groups,
       the groups with a tier, the sum of TotalIssues. A group is the one the merge knows (Get-RASummaryGroupKey: its columns in
       small letters). The number of assets is not compared: the source estimates it (dcount). #>
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)]$Plan)
    $i = 0
    $by = @(foreach ($k in $Plan.Keys) { 'SIGroup{0} = tolower(tostring({1}))' -f $i, $k; $i++ }) -join ', '
    return ((Get-RALaQueryBody -Query $Query) + [Environment]::NewLine +
            ('| summarize SIIssues = sum(tolong(TotalIssues)), SITier = max(iff(isnotempty(tostring(column_ifexists("CriticalityTier", ""))), 1, 0)) by {0}' -f $by) + [Environment]::NewLine +
            '| summarize SIRows = count(), SITiered = sum(SITier), SIIssues = sum(SIIssues)')
}

function New-RALaNotWholeError {
    <# A report read in parts that could not be shown to be equal to the whole answer. Marked like a lookup that cannot be read
       (Data SIRALookupUnavailable), so the report ends NOT COMPLETE in one decision: it keeps its last complete result and
       nothing of it is counted as gone. Never 'Unverified'.
       -NotEqual: both sides were counted and they differ (Data SIRALaNotEqual) -- the one case Invoke-RALaPartedRead reads
       once more before it gives up. #>
    param([Parameter(Mandatory)][int]$Parts, [Parameter(Mandatory)][string]$Why, [string]$ReportName = '', [string]$Cut = 'its result rows were cut', [switch]$NotEqual)
    $ex = New-Object System.InvalidOperationException(('{0} was read in {1} parts ({3}) and could not be shown to be whole: {2}. The findings are unknown for this run, not resolved.' -f $(if ($ReportName) { 'the query of report ''' + $ReportName + '''' } else { 'the report''s query' }), $Parts, $Why, $Cut))
    $ex.Data['SIRALookupUnavailable'] = $true
    if ($NotEqual) { $ex.Data['SIRALaNotEqual'] = $Why }
    return $ex
}

function Complete-RALaReportParts {
    <# The check of a report read in parts: rows, rows with a tier and the sum of SICutKey must be EQUAL to those of the whole
       result, asked once (-Read) right after the last part. Not equal (-NotEqual), or no answer: New-RALaNotWholeError. SICutKey is taken
       off the rows. An error that is not a limit of the service is passed on as it is (the caller's own retry).
       -AssetCut (a report cut at the assets): not equal is the same error, but no answer, for any reason, is not one -- the
       rows are used and the answer says why they are not verified.
       -Plan (a Summary report, its shares already put together in -Rows): the groups, the groups with a tier and the sum of
       TotalIssues are compared instead -- a share of a group has no SICutKey the whole group could be equal to.
       -CutText: how it was cut, in the error's words, when it was cut another way (RA-LaCiSplit.ps1).
       Returns @{ WithTier; NotVerified }. #>
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][scriptblock]$Read, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Rows,
          [Parameter(Mandatory)][int]$Parts, [string]$ReportName = '', [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [switch]$AssetCut, [AllowNull()]$Plan = $null, [string]$CutText = '')
    $cut = if ($CutText) { $CutText } elseif ($AssetCut) { 'each part a share of its assets' } else { 'its result rows were cut' }
    $ask = if ($null -ne $Plan) { Get-RALaSummaryCheckQuery -Query $Query -Plan $Plan } else { Get-RALaReportCheckQuery -Query $Query }
    $sumCol = if ($null -ne $Plan) { 'SIIssues' } else { 'SIKeySum' }
    $value = { param($o, $k) if ($o -is [System.Collections.IDictionary]) { $o[$k] } elseif ($null -ne $o -and $o.PSObject.Properties[$k]) { $o.$k } else { $null } }
    [long]$tiered = 0; [long]$sum = 0; [long]$noKey = 0
    foreach ($row in $Rows) {
        if ("$(& $value $row 'CriticalityTier')" -ne '') { $tiered++ }
        if ($null -ne $Plan) { $v = & $value $row 'TotalIssues'; if ("$v" -ne '') { $sum += [long]$v }; continue }
        $k = & $value $row 'SICutKey'
        if ("$k" -eq '') { $noKey++ } else { $sum += [long]$k }
        if ($row -is [System.Collections.IDictionary]) { [void]$row.Remove('SICutKey') } else { [void]$row.PSObject.Properties.Remove('SICutKey') }
    }
    $answer = $null
    try { $answer = Invoke-RALaPartedRead -Query $ask -Read $Read -What 'the report''s query' -ReportName $ReportName -Sleep $Sleep -Whole }
    catch {
        if ($AssetCut) { return @{ WithTier = $tiered; NotVerified = ('the source did not count it ({0})' -f (("$($_.Exception.Message)" -split "`n") | Select-Object -First 1).Trim()) } }
        $marked = $false; $ex = $_.Exception
        while ($null -ne $ex) { if ($ex.Data -and ($ex.Data.Contains('SIRALookupUnavailable') -or $ex.Data.Contains('SIRALookupTooLarge'))) { $marked = $true; break }; $ex = $ex.InnerException }
        if (-not $marked) { throw }
        throw (New-RALaNotWholeError -Parts $Parts -ReportName $ReportName -Why ('the source did not count it, so its rows could not be checked -- no row is known to be missing ({0})' -f $_.Exception.Message))
    }
    $c = @($answer.Rows) | Select-Object -First 1
    $all = & $value $c 'SIRows'; $allTiered = & $value $c 'SITiered'; $allSum = & $value $c $sumCol
    if ("$all" -eq '0' -and "$allTiered" -eq '') { $allTiered = 0 }   # no groups: the sum of nothing
    if ("$all" -eq '' -or "$allTiered" -eq '') {
        if ($AssetCut) { return @{ WithTier = $tiered; NotVerified = 'the source''s count came back without a number' } }
        throw (New-RALaNotWholeError -Parts $Parts -ReportName $ReportName -Why 'the source''s count came back without a number, so its rows could not be checked -- no row is known to be missing')
    }
    if ("$allSum" -eq '') { $allSum = 0 }   # no rows: the sum of nothing
    # 'the source holds N row(s) ... retrieved M' is the wording the cause and uplink texts read (SI-UplinkCauses.ps1)
    if ([long]$all -ne [long]$Rows.Count) { throw (New-RALaNotWholeError -NotEqual -Parts $Parts -ReportName $ReportName -Cut $cut -Why ('the source holds {0} row(s) for this report, the run retrieved {1}' -f [long]$all, $Rows.Count)) }
    if ([long]$allTiered -ne $tiered) { throw (New-RALaNotWholeError -NotEqual -Parts $Parts -ReportName $ReportName -Cut $cut -Why ('the source holds {0} row(s) for this report, the run retrieved {1}, but {2} of the source''s have a tier and {3} of the run''s' -f [long]$all, $Rows.Count, [long]$allTiered, $tiered)) }
    if ($null -ne $Plan -and [long]$allSum -ne $sum) { throw (New-RALaNotWholeError -NotEqual -Parts $Parts -ReportName $ReportName -Cut $cut -Why ('the source holds {0} row(s) for this report, the run retrieved {1}, but the source''s count {2} issue(s) and the run''s {3}' -f [long]$all, $Rows.Count, [long]$allSum, $sum)) }
    if ($null -eq $Plan -and ($noKey -gt 0 -or [long]$allSum -ne $sum)) { throw (New-RALaNotWholeError -NotEqual -Parts $Parts -ReportName $ReportName -Cut $cut -Why ('the source holds {0} row(s) for this report, the run retrieved {1}, but they are not the same rows' -f [long]$all, $Rows.Count)) }
    return @{ WithTier = $tiered; NotVerified = '' }
}

function Get-RALaSourcePartition {
    <#
        PURE. #1107 (live 2026-11-04, a large install: the CI lookup _ciPeer ran Log Analytics out of memory --
        E_LOW_MEMORY_CONDITION -- in 1 part and in 2, because Get-RALaPartQuery cuts a query's RESULT: every part built the
        whole lookup before its filter, so more parts could not help). A CI block (RA-CiKql.ps1) can be cut at its SOURCE:
        right after the core's `| where isnotempty(_ciId)` each part keeps only its share of the CIs, so it builds 1/N of
        the lookup. The core keeps the CIs of the newest build only, so every CI has the same _ciBuild and the block's
        last `arg_max(_ciBuild, *) by _ciKey` is a tie among them: a key two CIs share in different parts is kept ONCE
        after the parts are merged (the first one), which is what the whole query keeps. Returns @{ Can; Anchor;
        DedupeColumn } -- Can = $false for any other query (it keeps the result cut).
    #>
    param([AllowEmptyString()][string]$Query = '')
    $anchor = '| where isnotempty(_ciId)'
    $no = [pscustomobject]@{ Can = $false; Anchor = ''; DedupeColumn = '' }
    if (-not "$Query".Contains($anchor)) { return $no }
    # one CI core only (a query with two cores is not cut at the source -- each would need its own filter)
    if (([regex]::Matches($Query, [regex]::Escape($anchor))).Count -ne 1) { return $no }
    $dedupe = ''
    if ($Query -match '\|\s*project\s+_peerKey\s*=\s*_ciKey\b') { $dedupe = '_peerKey' }
    elseif ($Query -match '\|\s*project\s+_ciKey\s*,') { $dedupe = '_ciKey' }
    elseif ($Query -match '\|\s*project\s+si_ci_id\s*=\s*_ciId\b') { $dedupe = 'si_ci_id' }
    else { return $no }   # a CI core whose output key is not known here: the result cut, as before
    [pscustomobject]@{ Can = $true; Anchor = $anchor; DedupeColumn = $dedupe }
}

function Get-RALaSourcePartQuery {
    <# PURE. Part -Part of -Parts of a CI block cut at its SOURCE (Get-RALaSourcePartition): the filter on a hash of the
       CI id goes right after the core's anchor line. Every CI is in exactly one part. #>
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][int]$Parts, [Parameter(Mandatory)][int]$Part)
    $anchor = '| where isnotempty(_ciId)'
    $i = $Query.IndexOf($anchor)
    if ($i -lt 0) { throw 'not a CI block: no source to cut' }
    $end = $i + $anchor.Length
    $Query.Substring(0, $end) + (' | where abs(hash(_ciId)) % {0} == {1}' -f $Parts, $Part) + $Query.Substring($end)
}

function New-RALaTooLargeError {
    <# si-ra-0302 (too-large): no number of parts makes the read fit. Marked like the "no slice count can make this report
       fit" error (Data SIRALookupTooLarge), so the bucket loop ends the report at once -- not complete, its findings
       unknown, never fewer rows stored as whole -- and the run goes on. #>
    param([Parameter(Mandatory)][string]$Message)
    $ex = New-Object System.InvalidOperationException($Message)
    $ex.Data['SIRALookupTooLarge'] = $true
    return $ex
}

function New-RALaServiceBusyError {
    <# The read stopped while Log Analytics was short of memory, also after the waits: the service's state at that moment, never
       "too large". Marked as a lookup that cannot be read (Data SIRALookupUnavailable), so the report ends not complete in one
       decision and the run goes on. Worded so it classifies as the platform's (temporarily unavailable), with no size word. #>
    param([Parameter(Mandatory)][string]$What)
    $lead = if ($What -eq 'the report''s query') { 'the report''s query could not be read' } else { 'a lookup this report needs could not be read ({0})' -f $What }
    $ex = New-Object System.InvalidOperationException(('{0} -- Log Analytics is temporarily unavailable for it: it was short of memory each time it was asked, also after waiting. The findings are unknown for this run, not resolved.' -f $lead))
    $ex.Data['SIRALookupUnavailable'] = $true
    return $ex
}

function Invoke-RALaPartedRead {
    <#
        #690 (37). A Log Analytics read whose answer comes back SHORT for a limit (Test-RALaLimitPartialError) is read again
        in parts (Get-RALaPartQuery): 2, then 4, 8 ... -- every part must come back whole, and the rows of all parts are the
        result. MEASURED stop, never a cap, on the refusals with NO rows: one inside the part refused at the previous count, or
        at an earlier position, adds one; one that moved FORWARD out of that part (not inside it, and at a later position)
        leaves the count as it is. Two (four for a source cut) say the work is the limit -- more parts cannot help, and the
        read fails as too large (si-ra-0302). A short answer that held rows is a result over the size limit, which more parts
        do shrink: it resets the count.
        Any other error is passed on as it is. -Read { param($Kql) rows } is the reader (and the seam for tests).
        Returns @{ Rows; Parts; NotVerified }.
        A REPORT (-What 'the report''s query') is cut by its result rows and used only when it is equal to the whole answer
        (Complete-RALaReportParts), unless it is one that looks at one asset per row (Test-RALaAssetCutReport): that one is
        cut at the assets, and when the whole can't be counted its rows are used, NotVerified says why, and the report is
        remembered as not verified in this run (Add-RALaUnverifiedReport). A Summary report cut that way answers whole groups:
        the shares are put together here (Get-RALaAssetSummaryPlan, Merge-RASummaryBucketRows), and a group that can't be is
        not complete. A report's count, and -Whole, are never cut: refused = no answer.
        NOT EQUAL ONCE IS NOT YET A FAULT (3.1.122): the parts and the check are questions at different moments, and midnight
        UTC, a new build of the CIs or the end of a time window between them changes a row (a day count) without anything
        lost. So the parts AND the check are read once more, in as many parts; not equal again = not complete, never a third
        read. When the second check can't be answered the first difference stands: never "not verified" after a difference.
        No answer of the check, and groups that can't be put together, are not read again: a second read says the same.
    #>
    param([Parameter(Mandatory)][string]$Query, [Parameter(Mandatory)][scriptblock]$Read, [string]$What = 'the query', [int]$Parts = 1,
          # #1107: the wait before a part refused for the SERVICE's low memory is asked again (the seam for tests)
          [scriptblock]$Sleep = { param($s) Start-Sleep -Seconds $s }, [string]$ReportName = '', [switch]$Whole,
          # a STEP of another read (RA-LaCiSplit.ps1), which says itself how it is cut (Get-RALaSourcePartition's shape; KeyColumn:
          # the column a result cut goes by) and checks the whole itself: never a report here, never checked here
          [AllowNull()]$Source)
    $n = [Math]::Max(1, $Parts)
    $isReport = ($null -eq $Source -and $What -eq 'the report''s query')
    $byAsset = ($isReport -and (Test-RALaAssetCutReport -ReportName $ReportName -Query $Query))
    $byResult = ($isReport -and -not $byAsset)
    $neverCut = ([bool]$Whole -or ($isReport -and (Test-RALaCountQuery -Query $Query)))
    # what the log lines call it: a report by its name, and how it is cut
    $said = if ($isReport -and $ReportName) { 'report ''{0}'': its query' -f $ReportName } else { $What }
    # #1107 (live 2026-11-04, a large install: the CI lookup refused with E_LOW_MEMORY_CONDITION during a run, and read
    # whole in 6 s an hour later): Log Analytics' OWN low-memory condition is the service's state at that moment, not the
    # size of the query -- the same part is asked again after a wait (30 s, 60 s, 120 s) before it counts as a refusal
    $busyWaits = @(30, 60, 120)
    $busyRx = '(?i)E_LOW_MEMORY_CONDITION|Low memory condition'
    $emptyRefusals = 0
    # #1107: a CI block is cut at its SOURCE (each part builds 1/N of it, so more parts DO shrink the work); any other query
    # keeps the result cut. The measured stop follows: a result cut repeats the whole work in every part, so two counts in a
    # row refused with no rows end it; a source cut halves the work with every doubling, so it ends only after FOUR such
    # doublings -- the work then is not the CIs'. Only a refusal that moved forward does not count, so this is a no-progress
    # rule and never a cap on the parts or on the size of a tenant.
    # 3.1.121: never for a report that looks at several assets together, also when it holds one CI block
    if ($byAsset -and -not (Get-RALaSourcePartition -Query $Query).Can) { $byAsset = $false; $byResult = $true }
    $plan = if ($byAsset -and $ReportName.Trim() -in $script:RALaAssetCutSummaries) { Get-RALaAssetSummaryPlan -Query $Query } else { $null }
    $src = if ($null -ne $Source) { $Source } elseif ($byResult) { [pscustomobject]@{ Can = $false; Anchor = ''; DedupeColumn = '' } } else { Get-RALaSourcePartition -Query $Query }
    $keyCol = if ($null -ne $Source -and $Source.PSObject.Properties['KeyColumn']) { [string]$Source.KeyColumn } else { '' }
    $stopAfter = if ($src.Can) { 4 } else { 2 }
    # the part refused at the previous count: part $prevI of $prevN (no count yet: $prevN = 0)
    $prevI = 0; $prevN = 0
    $notEqual = $null   # the first "not equal to the whole answer" of this report ($null = none yet)
    while ($true) {
        $acc = New-Object System.Collections.Generic.List[object]
        $refused = $null
        for ($i = 0; $i -lt $n; $i++) {
            $q = if ($n -eq 1) { $Query } elseif ($byResult) { Get-RALaReportPartQuery -Query $Query -Parts $n -Part $i } elseif ($null -ne $plan) { Get-RALaSourcePartQuery -Query $Query -Parts $n -Part $i } elseif ($byAsset) { Get-RALaSourcePartQuery -Query (Get-RALaReportKeyedQuery -Query $Query) -Parts $n -Part $i } elseif ($src.Can) { Get-RALaSourcePartQuery -Query $Query -Parts $n -Part $i } elseif ($keyCol) { (Get-RALaQueryBody -Query $Query) + [Environment]::NewLine + ('| where {0} % {1} == {2}' -f $keyCol, $n, $i) } else { Get-RALaPartQuery -Query $Query -Parts $n -Part $i }
            $got = $null; $busy = 0
            while ($true) {
                try { $got = & $Read $q; break }
                catch {
                    if (-not (Test-RALaLimitPartialError -Err $_)) { throw }
                    if ("$($_.Exception.Message)" -match $busyRx -and $busy -lt $busyWaits.Count) {
                        $w = $busyWaits[$busy]; $busy++
                        if (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) {
                            Write-Info ("{0}: Log Analytics was short of memory for it -- asked again in {1} s ({2} of {3})" -f $said, $w, $busy, $busyWaits.Count)
                        }
                        & $Sleep $w
                        continue
                    }
                    $refused = $_; break
                }
            }
            if ($null -ne $refused) { break }
            foreach ($x in @($got)) { if ($null -eq $x) { continue }; if ($x -is [array]) { foreach ($y in $x) { if ($null -ne $y) { $acc.Add($y) } } } else { $acc.Add($x) } }
        }
        if ($null -eq $refused) {
            # a source cut: a key two CIs share in different parts came back once from each -- kept ONCE (see the header of
            # Get-RALaSourcePartition: those rows are a tie the whole query also resolves to one). Never for a report: an asset is
            # in one part only, and several rows of one asset are several findings.
            if ($n -gt 1 -and $src.Can -and $src.DedupeColumn -and -not $byAsset) {
                $seen = New-Object 'System.Collections.Generic.HashSet[string]'
                $kept = New-Object System.Collections.Generic.List[object]
                foreach ($r in $acc) {
                    $k = if ($r -is [System.Collections.IDictionary]) { [string]$r[$src.DedupeColumn] } elseif ($r.PSObject.Properties[$src.DedupeColumn]) { [string]$r.($src.DedupeColumn) } else { $null }
                    if ($null -eq $k -or $seen.Add($k)) { $kept.Add($r) }
                }
                $acc = $kept
            }
            if ($n -gt 1 -and $null -ne $plan) {
                # every group once, from its shares; a group whose shares can't be put together is never handed on as several
                $put = Merge-RASummaryBucketRows -Rows $acc.ToArray() -Query $Query
                if (($acc.Count -gt 1 -and -not $put.Applied) -or [int]$put.Refused -gt 0) {
                    throw (New-RALaNotWholeError -Parts $n -ReportName $ReportName -Cut 'each part a share of its assets' -Why $(if ($put.Applied) { '{0} group(s) could not be put together from the parts' -f [int]$put.Refused } else { 'its groups could not be put together from the parts ({0})' -f $put.Reason }))
                }
                $acc = New-Object System.Collections.Generic.List[object]
                foreach ($r in @($put.Rows)) { $acc.Add($r) }
            }
            $checked = ''; $notVerified = ''
            if ($n -gt 1 -and $isReport) {
                $cmp = $null
                try { $cmp = Complete-RALaReportParts -Query $Query -Read $Read -Rows $acc -Parts $n -ReportName $ReportName -Sleep $Sleep -AssetCut:$byAsset -Plan $plan }
                catch {
                    if ($null -ne $notEqual -or -not ($_.Exception.Data -and $_.Exception.Data.Contains('SIRALaNotEqual'))) { throw }
                    $notEqual = $_.Exception
                }
                if ($null -eq $cmp) {
                    if (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) {
                        Write-Info ("{0}: its {1} parts are not equal to the whole answer ({2}) -- its data can have changed while it was read; the parts and the check are read once more" -f $said, $n, [string]$notEqual.Data['SIRALaNotEqual'])
                    }
                    $emptyRefusals = 0; $prevI = 0; $prevN = 0   # every part was answered: a refusal from here on is a first one
                    continue
                }
                if ($null -ne $notEqual -and [string]$cmp.NotVerified) { throw $notEqual }
                $how = if ($null -ne $plan) { 'each part a share of its assets, its groups put together again' } elseif ($byAsset) { 'each part a share of its assets' } else { 'cut by its result rows' }
                $notVerified = [string]$cmp.NotVerified
                if ($notVerified) {
                    $notVerified = 'read in {0} parts, not compared with the whole answer: {1}' -f $n, $notVerified
                    Add-RALaUnverifiedReport -ReportName $ReportName -Why $notVerified
                    if (Get-Command -Name Write-Warn2 -ErrorAction SilentlyContinue) { Write-Warn2 ("{0} was {1}. Its rows are used; a finding that is missing from them is not counted as gone in this run" -f $said, $notVerified) }
                } else { $checked = [string]::Format([System.Globalization.CultureInfo]::InvariantCulture, ' ({0}; equal to the whole answer: the same rows, {1:N0} with a tier)', $how, [long]$cmp.WithTier) }
            }
            if ($n -gt 1 -and (Get-Command -Name Write-Info -ErrorAction SilentlyContinue)) {
                Write-Info ([string]::Format([System.Globalization.CultureInfo]::InvariantCulture, "{0} was read in {1} parts ({2:N0} row(s)) -- one answer could not carry it{3}", $said, $n, $acc.Count, $checked))
            }
            return @{ Rows = $acc.ToArray(); Parts = $n; NotVerified = $notVerified }
        }
        # A part is `hash % n == i` in both cuts, so part p of m is parts p and p + m of 2m: the refused part lies inside the one
        # refused before when $i % $prevN is that part. Moved forward = not inside it and at a later position (i/n > prevI/prevN,
        # compared without division). The first refusal of a read counts: its region is the whole read.
        $movedForward = ($prevN -gt 0) -and (($i % $prevN) -ne $prevI) -and (([long]$i * $prevN) -gt ([long]$prevI * $n))
        if ((Get-RALaPartialRowCount -Err $refused) -gt 0) { $emptyRefusals = 0 }
        elseif (-not $movedForward) { $emptyRefusals++ }
        $prevI = $i; $prevN = $n
        if ($neverCut -or $emptyRefusals -ge $stopAfter) {
            if ("$($refused.Exception.Message)" -match $busyRx) { throw (New-RALaServiceBusyError -What $What) }
            if ($neverCut) { throw (New-RALaTooLargeError -Message ("{0} could not be counted: it is more than Log Analytics can answer in one question -- {1}" -f $said, (($refused.Exception.Message -split "`n") | Select-Object -First 1))) }
            throw (New-RALaTooLargeError -Message ("{0} is more than Log Analytics can answer: read in {1} part(s), a part still stopped at the service's limit before it returned a row, so reading it in more parts cannot make it fit -- {2}" -f $What, $n, (($refused.Exception.Message -split "`n") | Select-Object -First 1)))
        }
        $n = $n * 2
        if (Get-Command -Name Write-Info -ErrorAction SilentlyContinue) {
            Write-Info ("{0} is larger than one Log Analytics answer can carry -- reading it again in {1} parts (nothing of the short answer is kept{2})" -f $said, $n, $(if ($byResult) { '; cut by its result rows' } else { '' }))
        }
    }
}

function Invoke-LogAnalyticsKqlQueryParted {
    <# Invoke-LogAnalyticsKqlQuery, read in parts when one answer is too short for a limit (Invoke-RALaPartedRead). The
       same return shape: the rows array, comma-protected (assign it, never wrap the call in @()). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$WorkspaceResourceId, [Parameter(Mandatory)][string]$Query, [string]$What = 'the query', [string]$ReportName = '')
    $__laWs = $WorkspaceResourceId
    # (assigned, then handed on as ONE array: the reader answers `,@(rows)`)
    $__laRead = { param($q) $laRows = Invoke-LogAnalyticsKqlQuery -WorkspaceResourceId $__laWs -Query $q; , $laRows }
    # a report's own query: how it may be cut, and the check against the whole (Invoke-RALaReportRead, RA-LaCiSplit.ps1)
    $r = if ($What -eq 'the report''s query') { Invoke-RALaReportRead -Query $Query -What $What -ReportName $ReportName -Read $__laRead } else { Invoke-RALaPartedRead -Query $Query -What $What -Read $__laRead }
    return , @($r.Rows)
}
