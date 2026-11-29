#Requires -Version 7.0
<#
    #1468 THE SUMMARY GROUPS' STATEMENT OF BEFORE, AS THE ORACLE, AND THE COMPARE (tests only; dot-sourced by
    SIv3-SummaryGroupsPro, SIv3-FindingHistory and SIv3-DataSyncSuperlinear).

    The oracle is the statement exactly as it was at the base commit of the change: engine\_shared\SI-SummaryGroupings.ps1
    read from git (git show <base>:<path>) into its OWN dynamic module, so its functions never replace the current ones.
    No git = the oracle is not available and the caller FAILS (a proof that did not run is never green).

    The compare (Get-SISummaryGroupsDiffSql): every stored row of two sets, joined on the grouping and the keys' exact bytes;
    every other column compared byte for byte (NULL kept apart). The one exception (coordinator 2026-11-28): Label, only for
    the groups whose label's spellings differ only by case -- MAX under the database's case-insensitive collation answers
    whichever of those spellings the plan meets first, in the statement of before as well. Such a group is "label-case"
    (equal under the collation, other bytes); a label-case row outside the seed's own tie groups (Get-SISummaryGroupsLabelTiesSql)
    is a difference like any other.
#>

$script:SISummaryGroupsOracleBase = 'ef9a7bc43'
$script:SISummaryGroupsFoldBase = '46ce8e2bf'   # #1474: the statement just before the two variants were folded (with #1478's one spelling)
$script:SISummaryGroupsOraclePath = 'SOLUTIONS/SecurityInsight/engine/_shared/SI-SummaryGroupings.ps1'

function Get-SISummaryGroupsOracle {
    <# The statement of before: @{ Base; Plan; Full; Lifecycle; Changes } built by the base commit's own functions from the
       current definition file (its hash must equal the current plan's). Throws when git or the base commit is not there. #>
    param([Parameter(Mandatory)][string]$SolutionRoot, [string]$DefinitionPath, [string]$Base = $script:SISummaryGroupsOracleBase)   # -Base: another commit (#1474: the statement just before it, #1478's 46ce8e2bf)
    if (-not $DefinitionPath) { $DefinitionPath = Join-Path $SolutionRoot 'data-model\summary-groupings.locked.json' }
    $top = "$(& git -C $SolutionRoot rev-parse --show-toplevel 2>$null)".Trim()
    if ($LASTEXITCODE -or -not $top) { throw "the summary groups' oracle needs the git history (git rev-parse failed in $SolutionRoot)" }
    $lines = & git -C $top show ("{0}:{1}" -f $Base, $script:SISummaryGroupsOraclePath) 2>&1
    if ($LASTEXITCODE) { throw ("the summary groups' oracle: git show {0}:{1} failed -- {2}" -f $Base, $script:SISummaryGroupsOraclePath, ($lines -join ' ')) }
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('sgoracle_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $shared = Join-Path $dir 'engine\_shared'
    [void](New-Item -ItemType Directory -Force -Path $shared)
    $file = Join-Path $shared 'SI-SummaryGroupings.ps1'
    [IO.File]::WriteAllText($file, (($lines | ForEach-Object { [string]$_ }) -join "`n"))
    # its own module: nothing exported (Export-ModuleMember with a variable only), so the current functions stay as they are
    $m = New-Module -Name ('SISummaryGroupsOracle_' + [guid]::NewGuid().ToString('N').Substring(0, 8)) -ScriptBlock {
        param($p)
        . $p
        $SIOracleNothing = $null
        Export-ModuleMember -Variable 'SIOracleNothing'
    } -ArgumentList $file
    $o = & $m {
        param($def)
        $plan = Get-SISummaryGroupingPlan -Definition (Get-SISummaryGroupingDefinition -Path $def)
        [pscustomobject]@{
            Plan      = $plan
            Full      = Get-SISummaryGroupingSqlText -Plan $plan -Groupings @($plan.Groupings)
            Lifecycle = Get-SISummaryGroupingSqlText -Plan $plan -Groupings @($plan.Groupings) -Lifecycle
            Changes   = Get-SISummaryGroupingSqlText -Plan $plan -Groupings @($plan.Groupings) -Changes
        }
    } $DefinitionPath
    $o | Add-Member -NotePropertyName Base -NotePropertyValue $Base
    $o
}

function Get-SISummaryGroupsDiffSql {
    <#
        One scalar row: Missing (a row on one side only), ColumnDiffs (a row whose measures or attributes differ in any byte),
        LabelOther (a label that differs and is NOT equal under the collation), LabelCase (equal under the collation, other
        bytes), LabelCaseOutsideTies (a label-case row whose group is not one of dbo.sg_ties for -Counted), Rows (both sides).
        -A / -B: a table or a derived table with the stored columns. -Ties: '' = no tie table (every label-case row is outside).
    #>
    # Disallowed (the gate): a row on one side only, a measure in any byte, a label other than a label-case one of dbo.sg_ties,
    # an attribute other than a LIST attribute whose values are equal under the collation in a group of dbo.sg_listties
    # (coordinator 2026-11-28: the group's findings hold case-variant spellings of the value; the caller also asserts the
    # attributes' statement is unchanged from the base). AttrListCase = those allowed list differences; AttrOther = the rest.
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)][string]$A, [Parameter(Mandatory)][string]$B, [int]$Counted = 0, [string]$Ties = 'dbo.sg_ties', [string]$ListTies = 'dbo.sg_listties')
    $cols = @($Plan.MeasureIds) + @('AttributesJson')
    $same = { param($c) "((a.[{0}] IS NULL AND b.[{0}] IS NULL) OR CAST(a.[{0}] AS varbinary(max)) = CAST(b.[{0}] AS varbinary(max)))" -f $c }
    $anyDiff = (@($cols | ForEach-Object { 'NOT ' + (& $same $_) })) -join ' OR '
    $mDiff = (@($Plan.MeasureIds | ForEach-Object { 'NOT ' + (& $same $_) })) -join ' OR '
    $both = 'a.GroupingId IS NOT NULL AND b.GroupingId IS NOT NULL'
    $labDiff = 'NOT ' + (& $same 'Label')
    $tieOf = { param($t) if ($t) { "EXISTS (SELECT 1 FROM $t AS t WHERE t.Counted = $Counted AND t.GroupingId = a.GroupingId AND t.K1 = CAST(a.Key1 AS varbinary(800)) AND t.K2 = CAST(a.Key2 AS varbinary(800)) AND t.K3 = CAST(a.Key3 AS varbinary(800)))" } else { '1 = 0' } }
    $inTies = & $tieOf $Ties
    $inListTies = & $tieOf $ListTies
    # the attributes without the list ones (JSON_MODIFY ... NULL removes a property; the rest keep their bytes and order)
    $listIds = @($Plan.Groupings | ForEach-Object { @($_.Attributes) } | Where-Object { $_ -and $_.Op -eq 'list' } | ForEach-Object { $_.Id } | Select-Object -Unique)
    $strip = { param($al) $e = "$al.AttributesJson"; foreach ($id in $listIds) { $e = "JSON_MODIFY($e, '$.$id', NULL)" }; $e }
    $attrDiff = 'NOT ' + (& $same 'AttributesJson')
    $nonListSame = "((a.AttributesJson IS NULL AND b.AttributesJson IS NULL) OR CAST($(& $strip 'a') AS varbinary(max)) = CAST($(& $strip 'b') AS varbinary(max)))"
    $listCase = "$attrDiff AND $nonListSame AND a.AttributesJson = b.AttributesJson"
@"
SELECT ISNULL(SUM(x.Missing), 0) AS Missing, ISNULL(SUM(x.ColumnDiffs), 0) AS ColumnDiffs, ISNULL(SUM(x.LabelOther), 0) AS LabelOther,
       ISNULL(SUM(x.LabelCase), 0) AS LabelCase, ISNULL(SUM(x.LabelCaseOutsideTies), 0) AS LabelCaseOutsideTies, COUNT_BIG(*) AS [Rows],
       ISNULL(SUM(x.MeasureDiffs), 0) AS MeasureDiffs, ISNULL(SUM(x.AttrListCase), 0) AS AttrListCase, ISNULL(SUM(x.AttrListCaseOutsideTies), 0) AS AttrListCaseOutsideTies,
       ISNULL(SUM(x.AttrOther), 0) AS AttrOther,
       ISNULL(SUM(CASE WHEN x.Missing + x.MeasureDiffs + x.AttrOther + x.AttrListCaseOutsideTies + x.LabelOther + x.LabelCaseOutsideTies > 0 THEN 1 ELSE 0 END), 0) AS Disallowed
FROM (SELECT CASE WHEN a.GroupingId IS NULL OR b.GroupingId IS NULL THEN 1 ELSE 0 END AS Missing,
             CASE WHEN $both AND ($anyDiff) THEN 1 ELSE 0 END AS ColumnDiffs,
             CASE WHEN $both AND ($mDiff) THEN 1 ELSE 0 END AS MeasureDiffs,
             CASE WHEN $both AND $listCase THEN 1 ELSE 0 END AS AttrListCase,
             CASE WHEN $both AND $listCase AND NOT $inListTies THEN 1 ELSE 0 END AS AttrListCaseOutsideTies,
             CASE WHEN $both AND $attrDiff AND NOT ($listCase) THEN 1 ELSE 0 END AS AttrOther,
             CASE WHEN $both AND $labDiff AND NOT (a.Label IS NOT NULL AND b.Label IS NOT NULL AND a.Label = b.Label) THEN 1 ELSE 0 END AS LabelOther,
             CASE WHEN $both AND $labDiff AND a.Label = b.Label THEN 1 ELSE 0 END AS LabelCase,
             CASE WHEN $both AND $labDiff AND a.Label = b.Label AND NOT $inTies THEN 1 ELSE 0 END AS LabelCaseOutsideTies
      FROM $A AS a
      FULL JOIN $B AS b ON b.GroupingId = a.GroupingId AND CAST(b.Key1 AS varbinary(800)) = CAST(a.Key1 AS varbinary(800))
           AND CAST(b.Key2 AS varbinary(800)) = CAST(a.Key2 AS varbinary(800)) AND CAST(b.Key3 AS varbinary(800)) = CAST(a.Key3 AS varbinary(800))) AS x;
"@
}

function Get-SISummaryGroupsDiffShowSql {
    <# The first rows that differ (any column but a label-case label), as JSON of both sides -- said in a failure. #>
    param([Parameter(Mandatory)]$Plan, [Parameter(Mandatory)][string]$A, [Parameter(Mandatory)][string]$B)
    $cols = @($Plan.MeasureIds) + @('AttributesJson')
    $same = { param($c) "((a.[{0}] IS NULL AND b.[{0}] IS NULL) OR CAST(a.[{0}] AS varbinary(max)) = CAST(b.[{0}] AS varbinary(max)))" -f $c }
    $anyDiff = (@($cols | ForEach-Object { 'NOT ' + (& $same $_) })) -join ' OR '
@"
SELECT TOP (6) LEFT(CONCAT(N'A=', (SELECT a.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES), N' | B=', (SELECT b.* FOR JSON PATH, WITHOUT_ARRAY_WRAPPER, INCLUDE_NULL_VALUES)), 1800) AS J
FROM $A AS a
FULL JOIN $B AS b ON b.GroupingId = a.GroupingId AND CAST(b.Key1 AS varbinary(800)) = CAST(a.Key1 AS varbinary(800))
     AND CAST(b.Key2 AS varbinary(800)) = CAST(a.Key2 AS varbinary(800)) AND CAST(b.Key3 AS varbinary(800)) = CAST(a.Key3 AS varbinary(800))
WHERE a.GroupingId IS NULL OR b.GroupingId IS NULL OR $anyDiff
   OR (NOT $(& $same 'Label') AND NOT (a.Label IS NOT NULL AND b.Label IS NOT NULL AND a.Label = b.Label));
"@
}

function Get-SISummaryGroupsLabelTiesSql {
    <#
        dbo.sg_ties (made again): per variant, the groups of every grouping with a label whose LARGEST label (under the
        collation) has more than one spelling among the group's findings -- the groups where MAX answers the spelling the plan
        meets first. Keys as stored (the binary-first spelling, #1358), as bytes. An independent read of sidata.Finding by the
        definition's own value expressions (@CollectionId). Answers the count. -Lifecycle: the findings of
        sidata.FindingLifecycleRisk, one variant.
    #>
    param([Parameter(Mandatory)]$Plan, [switch]$Lifecycle)
    $ex = Get-SISummaryGroupingSqlValue -Field $Plan.Fields[$Plan.Exempted] -Plan $Plan
    $from = if ($Lifecycle) { "sidata.Finding AS f JOIN sidata.FindingLifecycleRisk AS lr ON lr.CollectionId = f.CollectionId AND lr.FindingId = f.FindingId CROSS APPLY (VALUES (CONVERT(bit, 0))) AS v(Counted) WHERE f.CollectionId = @CollectionId" }
            else { "sidata.Finding AS f CROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v(Counted) WHERE f.CollectionId = @CollectionId$(Get-SISummaryGroupingLifecycleSql) AND (v.Counted = 0 OR $ex = N'0')" }
    $gi = 0
    $parts = foreach ($g in @($Plan.Groupings | Where-Object { $_.LabelField })) {
        $gi++; $tt = '#t' + $gi; $mm = '#m' + $gi
        $k = @(for ($i = 0; $i -lt 3; $i++) { if ($g.Keys[$i]) { Get-SISummaryGroupingSqlValue -Field $Plan.Fields[$g.Keys[$i]] -Plan $Plan } else { "N''" } })
        $s = @(for ($i = 0; $i -lt 3; $i++) { if ($g.Keys[$i]) { Get-SISummaryGroupingKeySql -Expr ('t.k{0}' -f ($i + 1)) -Field $Plan.Fields[$g.Keys[$i]] } else { "N''" } })
        $lab = Get-SISummaryGroupingSqlValue -Field $Plan.Fields[$g.LabelField] -Plan $Plan
@"
SELECT v.Counted, $($k[0]) AS k1, $($k[1]) AS k2, $($k[2]) AS k3, $lab AS L INTO $tt FROM $from;
SELECT t.Counted, t.k1, t.k2, t.k3, MAX(t.L) AS M, $($s[0]) AS s1, $($s[1]) AS s2, $($s[2]) AS s3 INTO $mm FROM $tt AS t GROUP BY t.Counted, t.k1, t.k2, t.k3;
INSERT dbo.sg_ties (Counted, GroupingId, K1, K2, K3)
SELECT m.Counted, '$($g.Id)', CAST(m.s1 AS varbinary(800)), CAST(m.s2 AS varbinary(800)), CAST(m.s3 AS varbinary(800))
FROM $mm AS m JOIN $tt AS t ON t.Counted = m.Counted AND t.k1 = m.k1 AND t.k2 = m.k2 AND t.k3 = m.k3 AND t.L = m.M
GROUP BY m.Counted, m.s1, m.s2, m.s3 HAVING COUNT(DISTINCT CAST(t.L AS varbinary(2000))) > 1;
DROP TABLE $tt; DROP TABLE $mm;
"@
    }
@"
SET NOCOUNT ON;
IF OBJECT_ID('dbo.sg_ties') IS NOT NULL DROP TABLE dbo.sg_ties;
CREATE TABLE dbo.sg_ties (Counted BIT NOT NULL, GroupingId VARCHAR(40) NOT NULL, K1 VARBINARY(800) NOT NULL, K2 VARBINARY(800) NOT NULL, K3 VARBINARY(800) NOT NULL);
$($parts -join "`r`n")
SELECT COUNT_BIG(*) FROM dbo.sg_ties;
"@
}

function Get-SISummaryGroupsListTiesSql {
    <#
        dbo.sg_listties (made again): per variant, the groups of every grouping with a LIST attribute where the group's findings
        hold one value of that attribute's field in more than one spelling that the collation calls equal (the list's DISTINCT
        then keeps whichever spelling the plan meets). Keys as stored (the binary-first spelling), as bytes. An independent read of
        sidata.Finding by the definition's value expressions (@CollectionId). Answers the count. -Lifecycle as the label ties.
    #>
    param([Parameter(Mandatory)]$Plan, [switch]$Lifecycle)
    $ex = Get-SISummaryGroupingSqlValue -Field $Plan.Fields[$Plan.Exempted] -Plan $Plan
    $from = if ($Lifecycle) { "sidata.Finding AS f JOIN sidata.FindingLifecycleRisk AS lr ON lr.CollectionId = f.CollectionId AND lr.FindingId = f.FindingId CROSS APPLY (VALUES (CONVERT(bit, 0))) AS v(Counted) WHERE f.CollectionId = @CollectionId" }
            else { "sidata.Finding AS f CROSS APPLY (VALUES (CONVERT(bit, 0)), (CONVERT(bit, 1))) AS v(Counted) WHERE f.CollectionId = @CollectionId$(Get-SISummaryGroupingLifecycleSql) AND (v.Counted = 0 OR $ex = N'0')" }
    $gi = 0
    $parts = foreach ($g in @($Plan.Groupings)) {
        foreach ($at in @($g.Attributes | Where-Object { $_ -and $_.Op -eq 'list' })) {
            $gi++; $tt = '#lt' + $gi; $mm = '#lm' + $gi
            $k = @(for ($i = 0; $i -lt 3; $i++) { if ($g.Keys[$i]) { Get-SISummaryGroupingSqlValue -Field $Plan.Fields[$g.Keys[$i]] -Plan $Plan } else { "N''" } })
            $s = @(for ($i = 0; $i -lt 3; $i++) { if ($g.Keys[$i]) { Get-SISummaryGroupingKeySql -Expr ('t.k{0}' -f ($i + 1)) -Field $Plan.Fields[$g.Keys[$i]] } else { "N''" } })
            $val = Get-SISummaryGroupingSqlValue -Field $Plan.Fields[$at.Field] -Plan $Plan
@"
SELECT v.Counted, $($k[0]) AS k1, $($k[1]) AS k2, $($k[2]) AS k3, $val AS V INTO $tt FROM $from;
SELECT t.Counted, t.k1, t.k2, t.k3, $($s[0]) AS s1, $($s[1]) AS s2, $($s[2]) AS s3 INTO $mm FROM $tt AS t GROUP BY t.Counted, t.k1, t.k2, t.k3;
INSERT dbo.sg_listties (Counted, GroupingId, K1, K2, K3)
SELECT DISTINCT m.Counted, '$($g.Id)', CAST(m.s1 AS varbinary(800)), CAST(m.s2 AS varbinary(800)), CAST(m.s3 AS varbinary(800))
FROM $mm AS m
WHERE EXISTS (SELECT 1 FROM $tt AS t WHERE t.Counted = m.Counted AND t.k1 = m.k1 AND t.k2 = m.k2 AND t.k3 = m.k3 AND t.V <> N''
              GROUP BY t.V HAVING COUNT(DISTINCT CAST(t.V AS varbinary(2000))) > 1);
DROP TABLE $tt; DROP TABLE $mm;
"@
        }
    }
@"
SET NOCOUNT ON;
IF OBJECT_ID('dbo.sg_listties') IS NOT NULL DROP TABLE dbo.sg_listties;
CREATE TABLE dbo.sg_listties (Counted BIT NOT NULL, GroupingId VARCHAR(40) NOT NULL, K1 VARBINARY(800) NOT NULL, K2 VARBINARY(800) NOT NULL, K3 VARBINARY(800) NOT NULL);
$($parts -join "`r`n")
SELECT COUNT_BIG(*) FROM dbo.sg_listties;
"@
}

function Get-SISummaryGroupsAttributeStatements {
    <# The attributes' statements of one -AsSql text (per grouping with attributes: its CREATE INDEX on #f / #lf and its
       UPDATE ... AttributesJson, up to its WHERE s.GroupingId = ...;) in order -- the part the list exception relies on being
       the base's, unchanged. #>
    param([Parameter(Mandatory)][string]$Sql)
    @([regex]::Matches($Sql, "(?s)CREATE INDEX IX_f_\w+ ON #l?f .*?FROM #l?s AS s WHERE s\.GroupingId = N'[^']+';") | ForEach-Object { $_.Value })
}

function Get-SISummaryGroupsSnapshotSql {
    <# Copies the stored rows + state of @CollectionId into dbo.<Name>_sg / _sgc / _st (or the lifecycle tables into _lg / _lst). #>
    param([Parameter(Mandatory)][string]$Name, [switch]$Lifecycle)
    if ($Lifecycle) {
@"
IF OBJECT_ID('dbo.$($Name)_lg') IS NOT NULL DROP TABLE dbo.$($Name)_lg; IF OBJECT_ID('dbo.$($Name)_lst') IS NOT NULL DROP TABLE dbo.$($Name)_lst;
SELECT * INTO dbo.$($Name)_lg FROM sidata.SummaryGroupLifecycle WHERE CollectionId = @CollectionId;
SELECT Groups, Findings, DefinitionHash, Groupings INTO dbo.$($Name)_lst FROM sidata.SummaryGroupLifecycleState WHERE CollectionId = @CollectionId;
"@
    } else {
@"
IF OBJECT_ID('dbo.$($Name)_sg') IS NOT NULL DROP TABLE dbo.$($Name)_sg; IF OBJECT_ID('dbo.$($Name)_sgc') IS NOT NULL DROP TABLE dbo.$($Name)_sgc; IF OBJECT_ID('dbo.$($Name)_st') IS NOT NULL DROP TABLE dbo.$($Name)_st;
SELECT * INTO dbo.$($Name)_sg FROM sidata.SummaryGroup WHERE CollectionId = @CollectionId;
SELECT * INTO dbo.$($Name)_sgc FROM sidata.SummaryGroupCounted WHERE CollectionId = @CollectionId;
SELECT Groups, CountedGroups, Findings, DefinitionHash, Groupings INTO dbo.$($Name)_st FROM sidata.SummaryGroupState WHERE CollectionId = @CollectionId;
"@
    }
}

function Get-SISummaryGroupsStateDiffSql {
    <# 0 when the two state snapshots hold the same values (every column, as bytes), else 1. #>
    param([Parameter(Mandatory)][string]$A, [Parameter(Mandatory)][string]$B)
    "SELECT CASE WHEN (SELECT COUNT(*) FROM (SELECT * FROM $A EXCEPT SELECT * FROM $B) AS x) = 0 AND (SELECT COUNT(*) FROM (SELECT * FROM $B EXCEPT SELECT * FROM $A) AS y) = 0 AND (SELECT COUNT(*) FROM $A) = 1 AND (SELECT COUNT(*) FROM $B) = 1 THEN 0 ELSE 1 END"
}
