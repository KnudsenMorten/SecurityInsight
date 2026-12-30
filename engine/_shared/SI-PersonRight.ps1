<#
    SecurityInsight -- DOES THE PERSON WHO ASKED FOR IT STILL HAVE THE RIGHT TO IT?

    A change of a job's times and a release of held closes are asked for in the web app and carried out later, by a job. The
    web app checked the person when they asked; here the job looks again, on the Access page's own table
    (cfg.AccessAssignment), just before it does it. The answer:
      yes      the person's own line on the Access page has a role that is high enough
      no       the person was taken off the Access page AFTER they asked (also when a group there has the role), or their own line
               has a lower role and no group there has the role
      unknown  the table alone can not tell: a group there has the role (who is in it is Entra's answer), the person was never
               named there or was taken off before they asked, their line was copied from the sign-in application in Entra (a
               higher role that several installations' one application gives later is not copied, and the web app counts it), or
               nobody there has the role at all. What was right when it was asked for then goes on, and it is said
    Why the moment decides: the journal keeps a removal for ever, and a customer who replaces single people by a group takes them
    off by name. The web app checked them when they asked, so only what happened after that is news. Both times are the
    database's own clock, in UTC. A caller without the time of the request (-AskedAt) gets no 'no' from a removal.
    A read that FAILS throws: the caller lets the request wait and says so. READ ONLY. PS 5.1 and 7, no module.
#>

function Get-SIPersonRightSql {
    <# PURE. The Access page's lines, and the ones that were taken off it (the configuration journal, where the database has it). #>
    @"
IF OBJECT_ID(N'cfg.AccessAssignment') IS NULL
    SELECT CAST(N'none' AS nvarchar(8)) AS Kind, CAST(NULL AS nvarchar(64)) AS Id, CAST(NULL AS nvarchar(256)) AS Name, CAST(NULL AS nvarchar(320)) AS Mail, CAST(NULL AS nvarchar(16)) AS Role, CAST(NULL AS datetime2(3)) AS GoneUtc, 0 AS FromEntra;
ELSE
BEGIN
    DECLARE @q nvarchar(max) = N'SELECT CASE WHEN PrincipalType = N''Group'' THEN N''group'' ELSE N''user'' END AS Kind, PrincipalId COLLATE DATABASE_DEFAULT AS Id, DisplayName COLLATE DATABASE_DEFAULT AS Name, '
        + CASE WHEN COL_LENGTH(N'cfg.AccessAssignment', N'AccountMail') IS NULL THEN N'CAST(NULL AS nvarchar(320))' ELSE N'AccountMail COLLATE DATABASE_DEFAULT' END + N' AS Mail, Role COLLATE DATABASE_DEFAULT AS Role, CAST(NULL AS datetime2(3)) AS GoneUtc, CASE WHEN UpdatedBy = N''SecurityInsight (carried over from Entra)'' THEN 1 ELSE 0 END AS FromEntra FROM cfg.AccessAssignment';
    IF OBJECT_ID(N'cfg.ConfigJournal') IS NOT NULL
        SET @q += N' UNION ALL SELECT N''gone'', LEFT(j.EntityKey, 64) COLLATE DATABASE_DEFAULT, JSON_VALUE(j.BeforeJson, N''$.DisplayName'') COLLATE DATABASE_DEFAULT, JSON_VALUE(j.BeforeJson, N''$.AccountMail'') COLLATE DATABASE_DEFAULT, JSON_VALUE(j.BeforeJson, N''$.Role'') COLLATE DATABASE_DEFAULT, j.CommittedUtc, 0
          FROM cfg.ConfigJournal AS j WHERE j.Entity = N''access'' AND j.Op = N''Remove'' AND ISJSON(j.BeforeJson) = 1 AND NOT EXISTS (SELECT 1 FROM cfg.AccessAssignment AS a WHERE a.PrincipalId = j.EntityKey)';
    EXEC sp_executesql @q;
END
"@
}

function ConvertTo-SIPersonRightUtc {
    <# PURE. A time as the database gave it (UTC, no zone on it), or as text; $null = no time. #>
    param([AllowNull()]$Value)
    if ($Value -is [datetime]) { if ($Value.Kind -eq [DateTimeKind]::Unspecified) { return [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) }; return $Value.ToUniversalTime() }
    if ($Value -is [datetimeoffset]) { return $Value.UtcDateTime }
    $t = [datetime]::MinValue
    if ([datetime]::TryParse("$Value", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal', [ref]$t)) { return $t }
    $null
}

function Get-SIPersonRight {
    <#
        May -Person (the name the web app wrote down: their sign-in name, else their display name or object id) still do what
        needs -Role (Admin | SuperAdmin)? -Invoke: the Pro database seam (sql, params, mode).
        -AskedAt: when they asked for it, as the database wrote it down (UTC); none = a removal says nothing.
        @{ Answer = yes | no | unknown; Why }. Throws when the table can't be read.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [AllowEmptyString()][string]$Person, [Parameter(Mandatory)][ValidateSet('Admin', 'SuperAdmin')][string]$Role,
          [AllowNull()]$AskedAt = $null)
    $enough = if ($Role -eq 'SuperAdmin') { @('SuperAdmin') } else { @('Admin', 'SuperAdmin') }
    $rows = @(& $Invoke (Get-SIPersonRightSql) @{} 'reader' | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object {
        $r = $_
        $f = { param($n) if ($r -is [System.Collections.IDictionary]) { "$($r[$n])".Trim() } elseif ($r.PSObject.Properties[$n]) { "$($r.$n)".Trim() } else { '' } }
        [pscustomobject]@{ Kind = [string](& $f 'Kind'); Id = [string](& $f 'Id'); Name = [string](& $f 'Name'); Mail = [string](& $f 'Mail'); Role = [string](& $f 'Role'); FromEntra = ((& $f 'FromEntra') -eq '1')
                           GoneUtc = $(ConvertTo-SIPersonRightUtc $(if ($r -is [System.Collections.IDictionary]) { $r['GoneUtc'] } elseif ($r.PSObject.Properties['GoneUtc']) { $r.GoneUtc })) } })
    $who = "$Person".Trim()
    $isPerson = { param($x) $who -and ($x.Mail -eq $who -or $x.Name -eq $who -or $x.Id -eq $who) }
    $lines = @($rows | Where-Object { $_.Kind -in 'user', 'group' })
    $own = @($lines | Where-Object { $_.Kind -eq 'user' -and (& $isPerson $_) })
    if (@($own | Where-Object { $enough -contains $_.Role }).Count) { return @{ Answer = 'yes'; Why = '' } }
    # taken off by name after they asked is an answer of its own: whether a group there still lets them in is not looked at
    # (a request's time is kept in whole seconds, rounded, so within that second counts as after)
    $asked = ConvertTo-SIPersonRightUtc $AskedAt
    if (-not $own.Count -and $asked -and @($rows | Where-Object { $_.Kind -eq 'gone' -and $_.GoneUtc -and $_.GoneUtc -ge $asked.AddSeconds(-1) -and (& $isPerson $_) }).Count) { return @{ Answer = 'no'; Why = ('{0} does not have the role {1} any more (taken off the Access page)' -f $who, $Role) } }
    if ($lines.Count -eq 0) { return @{ Answer = 'unknown'; Why = 'nobody is named on the Access page' } }
    $able = @($lines | Where-Object { $enough -contains $_.Role })
    if ($able.Count -eq 0) { return @{ Answer = 'unknown'; Why = ('nobody on the Access page has the role {0}' -f $Role) } }
    $groups = @($able | Where-Object { $_.Kind -eq 'group' })
    if ($groups.Count) { return @{ Answer = 'unknown'; Why = ('the group {0} on the Access page has the role, and who is in it is not read here' -f $groups[0].Name) } }
    if (@($own | Where-Object { $_.FromEntra }).Count) { return @{ Answer = 'unknown'; Why = ('the line of {0} on the Access page was copied from the sign-in application, and what Entra gives them now is not read here' -f $who) } }
    if ($own.Count) { return @{ Answer = 'no'; Why = ('{0} does not have the role {1} any more (the Access page says {2})' -f $who, $Role, $own[0].Role) } }
    @{ Answer = 'unknown'; Why = ('{0} is not named on the Access page' -f $(if ($who) { $who } else { 'the person who asked' })) }
}
