#Requires -Version 5.1
<#
    SecurityInsight Pro -- REMEDIATION TASKS PER CI (REQUIREMENTS #1277; owner 2026-11-16: "one vulnerability per CI per task to
    perform" -- the CVEs / findings the task resolves are information on it). Additive to the Remediations (#636, one fix applied
    to many assets: SI-DataRemediation.ps1), which are not changed.

    ONE TASK = ONE THING TO DO ON ONE CI. Built by the data sync per collection, after the findings per CI and their lifecycle
    (sidata.CiFindingState) are stored:

      THE TASK KEY -- the finding field map's grouping rule (data-model/finding-fields.locked.json: si_security_grouping_parent
        and its kind, the SAME rule the ServiceNow grouping column uses -- one rule, never two), worked out ONCE per distinct
        finding signature (the fields the rule reads), never per finding:
          CVE on the OS        the update name ("(Last updated at ...)" cut), else "Security update KB<id>"
          other CVE            "Update <product> <version> (<vendor>)" -- SEVERAL VERSIONS ON ONE CI = SEVERAL TASKS (the
                               finding's ';'-separated versions are split, one task each)
          a BUNDLED library    the software evidence (Get-SISoftwareEvidence, the one interface to it): a copy that lies in
                               ANOTHER product's folder (install kind 'bundled') is ONE TASK PER APPLICATION -- "Update
                               <application> (bundles <product> <version>)", with every path of that copy; the fix comes from
                               that product's vendor. The product's own task stays only when a copy is NOT bundled.
          configuration / Azure / attack path / identity rule   the title (one task per setting)
          identity object      "Identity risk review: <category>"
          no known fix         no task (the finding keeps none -- never a guessed one)
        A name equal to the finding's asset or CMDB name is never a task.
      THE LINKS -- sidata.RemediationTaskFinding: every finding of the task (many-to-many). The finding keeps its own key.

    THE LIFECYCLE, RUN TO RUN (the close-loop rules -- absence is not remediation):
      open      while any linked finding is open (the task is worked out again from this collection's findings)
      closed    fixed            ONLY ON POSITIVE EVIDENCE: every linked finding is gone and the finding lifecycle closed it
                                 as remediated (which needs complete Risk Analysis runs); or -- a bundled task -- the finding is
                                 still there but the software evidence of that copy on the CI was READ this run with its paths on
                                 disk and none of the task's paths holds that library version any more. A finding still there
                                 whose task no longer comes out (its version moved or went blank, the rule names another task or
                                 none, the name is now the asset's own) closes as "task changed" -- never "fixed".
                exempted         every finding still there is exempted (an exempted finding never opens or keeps open a task; it
                                 stays visible on the asset); the exemption undone = the task reopens
                asset retired    the CI is retired (never "fixed")
                report changed   the report that found it asks something else now
                task changed     the finding is still there but now belongs to another task (its fix text changed)
      kept      anything not known: an incomplete or unknown run, a finding absent but not closed yet, a CI not seen or frozen,
                a bundled copy whose evidence was not read or was read without a path on disk (a registry row only), a CI whose
                evidence page failed to read -- the task is carried exactly as it was (InThisCollection = 0)
      reopened  a closed task worked out again (ReopenCount)
    Closed tasks are carried in every later collection for SI_Pro_FindingStateRetentionDays (365), like the closed findings.

    WHAT IS WRITTEN: sidata.RemediationTask / RemediationTaskFinding for the NEWEST complete collection (the base is the newest
    collection built before it), a range of CIs per transaction; the task rows of collections older than that base are removed.
    Collection.RemediationTasksAt marks it. ONE BUILD AT A TIME (an exclusive lock over the whole build). Every path on a task
    is kept in full (owner 2026-11-17). READ-ONLY towards every source. Never fails the data sync. No PowerShell
    module: every statement through the data sync's own SQL seam (-Invoke sql params mode).
    PowerShell 5.1 and 7: no ?. / ??, no ternary.
#>

$script:SIRemTaskRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
if (-not (Get-Command -Name Get-SIFindingFieldPlan -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($script:SIRemTaskRoot, 'data-model', 'SI-FindingFieldMapper.ps1')) }
if (-not (Get-Command -Name Get-SIDataModelTemplate -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($script:SIRemTaskRoot, 'data-model', 'SI-DataModelTemplates.ps1')) }
if (-not (Get-Command -Name Get-SISoftwareEvidence -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($script:SIRemTaskRoot, '_shared', 'SI-SoftwareEvidence.ps1')) }
if (-not (Get-Command -Name Invoke-SIDataFindingFold -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-DataFindingFold.ps1') }
if (-not (Get-Command -Name Get-SIDataFullListSql -ErrorAction SilentlyContinue)) { . ([IO.Path]::Combine($script:SIRemTaskRoot, '_shared', 'data-sql', 'SI-FullListSql.ps1')) }
# #1625 the retired CI behind an asset key: ONE resolution, the finding lifecycle's (Get-SIDataRetiredAssetApplySql)
if (-not (Get-Command -Name Get-SIDataRetiredAssetApplySql -ErrorAction SilentlyContinue)) { . (Join-Path $PSScriptRoot 'SI-DataCiLifecycle.ps1') }

# (lists are returned by functions, never read from a script variable: a file dot-sourced inside a function keeps its variables
# in THAT scope -- the trap of #961)

function Get-SIRemediationTaskColumns {
    <# PURE. The SI fields the grouping rule may read -> their stored column over a finding row f (k = the key parts).
       #1821 -Narrow: the same VALUES over a row f of this run's narrow findings (sidata.FindingNarrow), for a finding that does not
       need its document (Get-SIRemediationTaskNeedsDocSql): its lists are whole in their columns. #>
    param([switch]$Narrow)
    $c = [ordered]@{
        si_finding_type              = 'k.Typ'
        si_finding_key               = 'k.FKey'
        si_cve                       = 'f.Cve'
        si_component                 = 'f.Component'
        si_fix_recommended_update    = 'f.FixRecommendedUpdate'
        si_fix_recommended_update_id = 'f.FixRecommendedUpdateId'
        # #1403 the lists are stored cut to their column (400 / 2000 characters): a list that FILLS its column is read in full
        # from the finding's own document (SI-FullListSql.ps1; the report keeps up to 256 per list) -- never a list cut short
        si_affected_product          = (Get-SIDataFullListSql -Column 'f.AffectedProduct' -Bytes 800 -Keys 'si_affected_product', 'SI_AffectedProduct')
        si_affected_vendor           = (Get-SIDataFullListSql -Column 'f.AffectedVendor' -Bytes 800 -Keys 'si_affected_vendor', 'SI_AffectedVendor')
        si_affected_version          = (Get-SIDataFullListSql -Column 'f.AffectedVersion' -Bytes 800 -Keys 'si_affected_version', 'SI_AffectedVersion')
        # #1384 "<name> <version> (<vendor>)" per copy: pairs a multi-product finding's products with their versions (read for
        # such a finding alone -- a finding of one product needs no pairs, and its signatures stay as many as they were)
        si_affected_software         = "CASE WHEN f.AffectedProduct LIKE N'%;%' THEN $(Get-SIDataFullListSql -Column 'f.AffectedSoftware' -Bytes 4000 -Keys 'si_affected_software' -NullReadsFull) END"
        si_title                   = 'f.Title'
        si_category                  = 'f.Category'
        si_subcategory               = 'f.Subcategory'
        si_security_domain           = 'f.SecurityDomain'
        si_report_name               = 'f.ReportName'
        si_severity                  = 'f.Severity'
        # #1373 Defender's remediation type of a recommendation and its software (stored with the finding only: its document),
        # read for a recommendation's rows alone
        si_recommendation_remediation_type = "CASE WHEN k.Typ = N'recommendation' AND ISJSON(f.DetailJson) = 1 THEN JSON_VALUE(f.DetailJson, '`$.si_recommendation_remediation_type') END"
        si_recommendation_product          = "CASE WHEN k.Typ = N'recommendation' AND ISJSON(f.DetailJson) = 1 THEN JSON_VALUE(f.DetailJson, '`$.si_recommendation_product') END"
        si_recommendation_vendor           = "CASE WHEN k.Typ = N'recommendation' AND ISJSON(f.DetailJson) = 1 THEN JSON_VALUE(f.DetailJson, '`$.si_recommendation_vendor') END"
    }
    if ($Narrow) {
        $c['si_affected_product'] = 'f.AffectedProduct'; $c['si_affected_vendor'] = 'f.AffectedVendor'; $c['si_affected_version'] = 'f.AffectedVersion'
        $c['si_affected_software'] = "CASE WHEN f.AffectedProduct LIKE N'%;%' THEN f.AffectedSoftware END"
        foreach ($x in 'si_recommendation_remediation_type', 'si_recommendation_product', 'si_recommendation_vendor') { $c[$x] = "CASE WHEN k.Typ = N'recommendation' AND f.DjIsJson = 1 THEN f.[Dj_$x] END" }
    }
    $c
}

function Get-SIRemediationTaskNeedsDocSql {
    <# PURE. #1821 the condition (over a row -Alias of the narrow findings) under which a finding's lists must be read from its
       DOCUMENT: exactly the rows for which Get-SIDataFullListSql (Get-SIRemediationTaskColumns) opens it -- a product, vendor or
       version list that fills its column, or several products whose software list is missing or fills its column. #>
    param([string]$Alias = 'f')
    "(DATALENGTH({0}.AffectedProduct) >= 800 OR DATALENGTH({0}.AffectedVendor) >= 800 OR DATALENGTH({0}.AffectedVersion) >= 800 OR ({0}.AffectedProduct LIKE N'%;%' AND ({0}.AffectedSoftware IS NULL OR DATALENGTH({0}.AffectedSoftware) >= 4000)))" -f $Alias
}

function Get-SIRemediationTaskRuleFields {
    <#
        PURE. The fields the grouping rule reads (every item of si_security_grouping_parent / _name / _kind: its source paths,
        its template placeholders, its condition's fields), the finding type always. @{ Known (stored on the finding);
        Unknown (not stored -- such a source gives no task) }.
    #>
    param([Parameter(Mandatory)]$Plan)
    $cols = Get-SIRemediationTaskColumns
    $seen = New-Object 'System.Collections.Generic.List[string]'
    $seen.Add('si_finding_type')
    foreach ($fld in 'si_security_grouping_parent', 'si_security_grouping_name', 'si_security_grouping_kind') {
        if (-not $Plan.Items.ContainsKey($fld)) { continue }
        foreach ($it in $Plan.Items[$fld]) {
            $names = New-Object 'System.Collections.Generic.List[string]'
            foreach ($s in @($it.Sources)) {
                $ss = [string]$s
                if ($ss.StartsWith('$template:')) { foreach ($m in [regex]::Matches($ss, '\{([A-Za-z_][A-Za-z0-9_\.]*)\}')) { $names.Add($m.Groups[1].Value) } }
                elseif (-not $ss.StartsWith('$')) { $names.Add($ss) }
            }
            if ($null -ne $it.When) { foreach ($w in @(Get-SIConditionFields $it.When)) { $names.Add([string]$w) } }
            foreach ($n in $names) {
                $root = ([regex]::Match([string]$n, '^[A-Za-z_][A-Za-z0-9_]*')).Value
                if ($root -and -not $seen.Contains($root)) { $seen.Add($root) }
            }
        }
    }
    # #1373 a rule on Defender's remediation type: the task reads the software it is about too (Product / Vendor of the task)
    if ($seen.Contains('si_recommendation_remediation_type')) { foreach ($x in 'si_recommendation_product', 'si_recommendation_vendor') { if (-not $seen.Contains($x)) { $seen.Add($x) } } }
    # #1384 a rule on the affected product: the task reads the affected software too (the product / version pairs of a finding
    # that names several products -- one task per product)
    if ($seen.Contains('si_affected_product') -and -not $seen.Contains('si_affected_software')) { $seen.Add('si_affected_software') }
    $known = @($seen | Where-Object { $cols.Contains($_) })
    $unknown = @($seen | Where-Object { -not $cols.Contains($_) })
    [pscustomobject]@{ Known = [string[]]$known; Unknown = [string[]]$unknown }
}

function Get-SIRemediationTaskKeyApplySql {
    <# PURE. The parts of a finding row f: its owner (the CI, or asset:<id>) and finding key, as the findings per CI make them.
       #1431 (review B3) safe in itself: a key without '|' (sp.P = 0, left out by every statement's sp.P > 1) gives an empty owner
       instead of LEFT's "Invalid length parameter" -- whatever order the server evaluates the filter in; no row it keeps changes. #>
    @'
CROSS APPLY (SELECT CHARINDEX(N'|', f.RaFindingKey) AS P) AS sp
CROSS APPLY (SELECT LEFT(f.RaFindingKey, CASE WHEN sp.P > 1 THEN sp.P - 1 ELSE 0 END) AS OwnerKey, SUBSTRING(f.RaFindingKey, sp.P + 1, 900) AS KeyPart) AS o
CROSS APPLY (SELECT LEFT(CASE WHEN LOWER(f.ConfigurationId) = o.KeyPart THEN f.ConfigurationId ELSE o.KeyPart END, 256) AS FKey) AS k0
CROSS APPLY (SELECT k0.FKey, CASE WHEN k0.FKey LIKE N'CVE-[0-9][0-9][0-9][0-9]-%' THEN N'cve' ELSE N'recommendation' END AS Typ) AS k
'@
}

function Get-SIRemediationTaskSigExpr {
    <# PURE. The finding's SIGNATURE: SHA-256 over the finding type and every field the rule reads (in -Fields' order). -Narrow: see Get-SIRemediationTaskColumns. #>
    param([Parameter(Mandatory)][string[]]$Fields, [switch]$Narrow)
    $cols = Get-SIRemediationTaskColumns -Narrow:$Narrow
    $parts = New-Object 'System.Collections.Generic.List[string]'
    foreach ($f in $Fields) { $parts.Add(("ISNULL(CONVERT(nvarchar(max), {0}), N'')" -f $cols[$f])) }
    "HASHBYTES('SHA2_256', CONCAT(N'', " + ($parts -join ", NCHAR(31), ") + "))"
}

function Get-SIRemediationTaskSigSql {
    <# One row per distinct signature of the collection's findings (@CollectionId): SigHash, the fields (c0..cn), N.
       #1484 -Changes: only the findings of the CIs this build works out (the carried ones need none). #>
    param([Parameter(Mandatory)][string[]]$Fields, [switch]$Changes)
    $cols = Get-SIRemediationTaskColumns
    $sel = New-Object 'System.Collections.Generic.List[string]'
    $agg = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 0; $i -lt $Fields.Count; $i++) { $sel.Add(("CONVERT(nvarchar({2}), {0}) AS c{1}" -f $cols[$Fields[$i]], $i, $(if ($Fields[$i] -like 'si_affected_*') { 'max' } else { '4000' }))); $agg.Add(("MAX(x.c{0}) AS c{0}" -f $i)) }
    if ($Changes) {
        # #1484 the signature of every finding was worked out ONCE by the change inputs (sidata.RemediationTaskRowStage.SigHash, the
        # same expression): the same rows grouped by it -- the same MAX of each field over the same findings -- never worked out again
        return @"
SET NOCOUNT ON;
SELECT CONVERT(varchar(64), x.SigHash, 2) AS SigHex, $($agg -join ', '), COUNT_BIG(*) AS N
FROM (SELECT rs.SigHash, $($sel -join ', ')
      FROM sidata.RemediationTaskRowStage AS rs
      JOIN sidata.Finding AS f ON f.CollectionId = CONVERT(int, @CollectionId) AND f.FindingId = rs.FindingId
$(Get-SIRemediationTaskKeyApplySql)
      WHERE rs.BuildId = CONVERT(uniqueidentifier, @BuildId)$(Get-SIRemediationTaskDirtySql -Collection 'CONVERT(int, @CollectionId)' -Owner 'rs.OwnerKey')) AS x
GROUP BY x.SigHash
ORDER BY x.SigHash;
"@
    }
    @"
SET NOCOUNT ON;
SELECT CONVERT(varchar(64), x.SigHash, 2) AS SigHex, $($agg -join ', '), COUNT_BIG(*) AS N
FROM (SELECT $(Get-SIRemediationTaskSigExpr -Fields $Fields) AS SigHash, $($sel -join ', ')
      FROM sidata.Finding AS f
$(Get-SIRemediationTaskKeyApplySql)
      WHERE f.CollectionId = CONVERT(int, @CollectionId) AND f.RaFindingKey IS NOT NULL AND sp.P > 1) AS x
GROUP BY x.SigHash
ORDER BY x.SigHash;
"@
}

#region #1283 THE TASK REPORTS FOR IT OPERATIONS (owner 2026-11-18: "a summarized version so we can figure out candidates for
# large-scale deployment using patch tools, policies, deployments" / "think as an it operation team"). The web app's task reports
# group the task rows; what is heavy at a large install (distinct CVEs over every link) is stored here per collection, by the
# build that writes the tasks, from the collection's FINAL task rows -- the same rows and rules the task grid reads.

function Get-SIRemediationTaskChannelSql {
    <# PURE. The tool that fits a task, from its kind (the web app's RemediationTaskReports.Channels holds the same words):
       a security update -> Patch tool; a software upgrade or a bundled application's vendor update -> Software deployment;
       a configuration -> Policy; a cloud recommendation -> Azure; everything else (identity, attack path) -> Manual. #>
    param([Parameter(Mandatory)][string]$Kind)
    "CASE $Kind WHEN N'security-update' THEN N'Patch tool' WHEN N'software-upgrade' THEN N'Software deployment' WHEN N'bundled-upgrade' THEN N'Software deployment'" +
    " WHEN N'configuration' THEN N'Policy' WHEN N'cloud-recommendation' THEN N'Azure' ELSE N'Manual' END"
}

function Get-SIRemediationTaskRatingRankSql {
    <# PURE. A finding's risk rating (Critical | High | Moderate | Low, banded by Risk Analysis) as a rank 4..1; 0 = none. #>
    param([Parameter(Mandatory)][string]$Column)
    "CASE LOWER(LTRIM(RTRIM(ISNULL($Column, N'')))) WHEN N'critical' THEN 4 WHEN N'high' THEN 3 WHEN N'moderate' THEN 2 WHEN N'medium' THEN 2 WHEN N'low' THEN 1 ELSE 0 END"
}

function Get-SIRemediationTaskRatingTextSql {
    <# PURE. A rating rank back to its words; NULL for none. #>
    param([Parameter(Mandatory)][string]$Rank)
    "CASE $Rank WHEN 4 THEN N'Critical' WHEN 3 THEN N'High' WHEN 2 THEN N'Moderate' WHEN 1 THEN N'Low' END"
}

function Get-SIRemediationTaskMinAssets {
    <# The "mass deployment" minimum (SI_Pro_TaskMassMinAssets, default 5, at least 1): a task open on at least this many
       assets is a candidate for one deployment. It CLASSIFIES rows -- no row is ever hidden by it. #>
    $n = 5
    $sv = Get-Variable -Name SI_Pro_TaskMassMinAssets -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    $x = 0; if ($null -ne $sv -and [int]::TryParse([string]$sv, [ref]$x) -and $x -ge 1) { $n = $x }
    $n
}

function Get-SIRemediationTaskReportsSql {
    <#
        PURE. The stored rows of the task reports for collection @c (inside the build, after its last range, before the mark):
          sidata.RemediationTaskRollup  one row per distinct task across assets, OPEN tasks only: assets (distinct CIs), Tier 0/1
                                        assets, findings (a sum: each finding is on one asset), DISTINCT CVEs over every link,
                                        highest severity and risk rating, highest and summed weighted risk (each asset's highest
                                        -- "assets x risk"), oldest first seen
          sidata.RemediationTaskTrend   one row per tool ('' = every tool): open tasks and assets, the oldest open, and what this
                                        build opened / closed as fixed / closed for another reason (#tr, added up per range)
        A trend row of a collection no longer stored is removed. One code path at every size; no cap.
    #>
    # ONE TEXT: the file the web app's proof tests run over their own task rows (RemediationTaskReportsLocalSqlTests)
    [IO.File]::ReadAllText((Join-Path $PSScriptRoot 'SI-DataRemediationTaskReports.sql'))
}
#endregion

function Get-SIRemediationTaskKey {
    <# PURE. The task key: '<kind>|<name, trimmed, lower case>' -- in full, never cut (the task id is a hash of it). #>
    param([string]$Kind, [string]$Name)
    $k = ('{0}|{1}' -f ([string]$Kind).Trim().ToLowerInvariant(), ([string]$Name).Trim().ToLowerInvariant())
    $k
}

function Split-SIRemediationTaskList {
    <# PURE. A ';'-separated value -> its distinct non-blank items (case-insensitive), in order. #>
    param($Value)
    $out = New-Object 'System.Collections.Generic.List[string]'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return , $out.ToArray() }
    foreach ($p in ([string]$Value).Split(';')) { $t = $p.Trim(); if ($t -and $seen.Add($t)) { $out.Add($t) } }
    , $out.ToArray()
}

function Get-SIRemediationTaskSoftwareUnits {
    <# PURE. #1384 the finding's software as aligned pairs -- the ONE rule (engine/data-model/SI-FindingFieldMapper.ps1
       Get-SIFindingSoftwarePairs, which every output's grouping value reads too). -Versions is not needed: a version is the
       item's own. #>
    param([string[]]$Products = @(), [string[]]$Versions = @(), [string[]]$Vendors = @(), $Software)
    , (Get-SIFindingSoftwarePairs -Products $Products -Vendors $Vendors -Software $Software)
}

function ConvertTo-SIRemediationTaskUnits {
    <#
    .SYNOPSIS  PURE. THE TASK RULE for one finding signature: the field values (-Values: SI field -> value, the finding type
               among them) -> the tasks it belongs to, each @{ TaskKey; TaskName; Kind; Product; Vendor; Version }. The name and
               the kind are the finding field map's si_security_grouping_parent / _kind (-Map); a finding naming SEVERAL
               versions of one product (or several products of one version) is split first -- one task per version. No value =
               no task (an empty list).
               #1384 (owner 2026-11-25 "no paths ?"): a finding naming SEVERAL PRODUCTS (one CVE in nodejs and .net) belongs to
               ONE TASK PER PRODUCT AND VERSION -- the pairs read from its affected software (Get-SIRemediationTaskSoftwareUnits),
               each named and keyed by its own product, version and vendor; never a ';'-joined name whose order moves run to
               run. When the pairs cannot be read, one task per product, its version not named (every installed version of it on
               the CI -- the evidence gives the versions and the paths, as for a Defender recommendation, #1373). The units come
               out sorted by key; any list left in a value is sorted (stable from run to run).
    #>
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Values, [Parameter(Mandatory)]$Map, $Plan, $ValueMaps)
    if ($null -eq $Plan) { $Plan = Get-SIFindingFieldPlan -Map $Map }
    $prods = Split-SIRemediationTaskList $Values['si_affected_product']
    $vers = Split-SIRemediationTaskList $Values['si_affected_version']
    $vends = Split-SIRemediationTaskList $Values['si_affected_vendor']
    $sorted = { param($l) $x = New-Object 'System.Collections.Generic.List[string]'; foreach ($i in @($l)) { $x.Add([string]$i) }; $x.Sort([StringComparer]::OrdinalIgnoreCase); ($x.ToArray() -join ';') }
    $variants = New-Object System.Collections.Generic.List[object]
    if ($prods.Count -gt 1) {
        # the ONE rule of a finding in several products (SI-FindingFieldMapper.ps1): its pairs, else one per product
        $vs = Get-SIFindingSoftwareVariants -Item ([pscustomobject]@{ si_affected_product = $Values['si_affected_product']; si_affected_version = $Values['si_affected_version']
                                                                               si_affected_vendor = $Values['si_affected_vendor']; si_affected_software = $Values['si_affected_software'] })
        foreach ($s in $vs) {
            $h1 = @{}; foreach ($k in $s.Keys) { if ($k -ne 'NoVersion' -or $s[$k]) { $h1[$k] = $s[$k] } }
            $variants.Add($h1)
        }
    }
    elseif ($vers.Count -gt 1) { foreach ($v in $vers) { $variants.Add(@{ si_affected_version = $v; si_affected_vendor = $(if ($vends.Count -le 1) { $Values['si_affected_vendor'] } else { & $sorted $vends }) }) } }
    else { $variants.Add(@{ si_affected_vendor = $(if ($vends.Count -le 1) { $Values['si_affected_vendor'] } else { & $sorted $vends }) }) }
    $units = [ordered]@{}
    foreach ($var in $variants) {
        $h = [ordered]@{}
        foreach ($k in $Values.Keys) { $v = $Values[$k]; if ($v -is [System.DBNull]) { $v = $null }; $h[[string]$k] = $v }
        foreach ($k in $var.Keys) { if ($k -ne 'NoVersion') { $h[[string]$k] = $var[$k] } }
        $item = [pscustomobject]$h
        $vals = ConvertTo-SIFindingFieldValues -Item $item -Map $Map -Plan $Plan -ValueMaps $ValueMaps -Fields @('si_security_grouping_parent', 'si_security_grouping_kind')
        $name = ''; if ($vals.Contains('si_security_grouping_parent')) { $name = ([string]$vals['si_security_grouping_parent']).Trim() }
        if (-not $name -and $var.ContainsKey('NoVersion') -and ([string]$h['si_finding_type']) -eq 'cve') {
            # #1384 the product's own task over every installed version ("Update <product> (<vendor>)"): only where the rule
            # names nothing else for it (an OS update, a security update by name keeps the rule's own task)
            $nm = ('Update {0}' -f $var['si_affected_product']); if ($var['si_affected_vendor']) { $nm = ('{0} ({1})' -f $nm, $var['si_affected_vendor']) }
            $key = Get-SIRemediationTaskKey -Kind 'software-upgrade' -Name $nm
            if (-not $units.Contains($key)) { $units[$key] = [pscustomobject][ordered]@{ TaskKey = $key; TaskName = $nm; Kind = 'software-upgrade'; Product = [string]$var['si_affected_product']; Vendor = [string]$var['si_affected_vendor']; Version = '' } }
            continue
        }
        if (-not $name) { continue }
        $kind = ''; if ($vals.Contains('si_security_grouping_kind')) { $kind = ([string]$vals['si_security_grouping_kind']).Trim().ToLowerInvariant() }
        if (-not $kind) { $kind = 'other' }
        $prod = ''; $ver = ''; $vend = ''
        if ($kind -eq 'software-upgrade') {
            $pp = Split-SIRemediationTaskList $h['si_affected_product']; if ($pp.Count -eq 1) { $prod = $pp[0] }
            $vv = Split-SIRemediationTaskList $h['si_affected_version']; if ($vv.Count -eq 1) { $ver = $vv[0] }
            $dd = Split-SIRemediationTaskList $h['si_affected_vendor']; if ($dd.Count -eq 1) { $vend = $dd[0] }
            # #1373 a Defender recommendation to update / upgrade software: the software Defender names (every installed version
            # of it on the CI -- the evidence gives the versions and the paths, #1366 P6)
            if (-not $prod -and -not $pp.Count -and [string]$h['si_recommendation_product']) {
                $prod = ([string]$h['si_recommendation_product']).Trim(); $ver = ''
                $vend = ([string]$h['si_recommendation_vendor']).Trim()
            }
        }
        $key = Get-SIRemediationTaskKey -Kind $kind -Name $name
        if ($units.Contains($key)) { continue }
        $units[$key] = [pscustomobject][ordered]@{ TaskKey = $key; TaskName = $name; Kind = $kind; Product = $prod; Vendor = $vend; Version = $ver }
    }
    # #1384 in key order: the same finding gives the same units in the same order, whatever order its lists came in
    # (ordinal: the same order on every platform and culture)
    $ks = New-Object 'System.Collections.Generic.List[string]'; foreach ($k in $units.Keys) { $ks.Add([string]$k) }; $ks.Sort([StringComparer]::Ordinal)
    , @($ks | ForEach-Object { $units[$_] })
}

function Get-SIRemediationTaskAppKeyName {
    <# PURE. An application's name as a task's KEY holds it: every version in it left out (a number with its dots, dashes,
       underscores and plus signs, a leading 'v'), so a folder named after its version (jdk-17.0.1 -> jdk-17.0.2, Python311 ->
       Python312) keeps the same task when the application updates. The name shown keeps the version. #>
    param([string]$Name)
    $k = [regex]::Replace([string]$Name, '(?i)[\s._+-]*v?\d[\d._+-]*', ' ')
    $k = ([regex]::Replace($k, '\s+', ' ')).Trim(' ', '-', '_', '.')
    if (-not $k) { return [string]$Name }
    $k
}

function Get-SIRemediationTaskBundledUnits {
    <#
    .SYNOPSIS  PURE. The software evidence of ONE software on ONE CI (-Rows: the evidence rows of the CI's devices for that
               product and version) -> @{ Known (evidence was read: at least one copy); KeepPlain (a copy that is NOT bundled
               exists -- the product's own task stays); DiskPaths (every path on disk of that software, ';' -- '' when the
               evidence has no disk path, only a registry row: then nothing is known about any copy's place); PlainPaths (the
               paths on disk of the copies that are NOT bundled, or whose application cannot be named -- the product's own
               task shows them, ';'); Units (one per
               application that bundles it: TaskKey, TaskName, Application, Paths, EvidenceAt) }. A registry row of a copy that
               has a disk path says nothing on its own.
               THE TASK'S IDENTITY NEVER HOLDS THE APPLICATION'S VERSION: an application updated from 1.2 to 1.3 that still
               bundles the same library keeps the same task (its key is the application's name); the name shows the version the
               inventory names (one version, else none).
               Every path is kept IN FULL, a user name in it included (owner 2026-11-17: the evidence an Admin needs).
    #>
    param([AllowEmptyCollection()][object[]]$Rows = @(), [Parameter(Mandatory)][string]$Product, [AllowEmptyString()][string]$Version = '')
    $rows = @($Rows | Where-Object { $null -ne $_ })
    $res = [pscustomobject]@{ Known = ($rows.Count -gt 0); KeepPlain = $false; DiskPaths = ''; PlainPaths = ''; Units = @() }
    if ($rows.Count -eq 0) { return $res }
    $g = { param($r, $n) $x = Get-SIEvValue $r $n; if ($x -is [System.DBNull]) { $null } else { $x } }
    $disk = @($rows | Where-Object { [string](& $g $_ 'PathType') -eq 'disk' })
    if ($disk.Count -eq 0) {
        # #1384 only a registry row of that version (Defender's uninstall entry: often the case for chrome, office, git, entra
        # connect): where the copy is on disk is not known (DiskPaths stays '' -- nothing is closed or split on it), but the
        # product's own task shows WHERE IT WAS FOUND -- the registry key(s), in full -- never an empty Paths beside evidence
        $res.KeepPlain = $true
        $reg = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($r in $rows) { $fp = [string](& $g $r 'FullPath'); if ($fp -and [string](& $g $r 'PathType') -eq 'registry') { [void]$reg.Add($fp) } }
        $res.PlainPaths = (@($reg) -join ';')
        return $res
    }
    $all = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $plain = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $apps = [ordered]@{}
    foreach ($r in $disk) {
        $fp = [string](& $g $r 'FullPath')
        if ($fp) { [void]$all.Add($fp) }
        # a copy that is not bundled -- or whose application cannot be named -- is the product's own task, with its paths (never dropped)
        if ([string](& $g $r 'InstallKind') -ne 'bundled') { $res.KeepPlain = $true; if ($fp) { [void]$plain.Add($fp) }; continue }
        $an = ([string](& $g $r 'Application')).Trim()
        if (-not $an) { $res.KeepPlain = $true; if ($fp) { [void]$plain.Add($fp) }; continue }
        # one unit per application KEY. A FOLDER-derived name leaves its version out of the key (two copies under versioned
        # folders -- jdk-17, jdk-21 -- are one task with every path of both); a name the INVENTORY matched keeps it (Python 2.7 and
        # Python 3.11 are two applications), and the inventory's own version field is never part of the key
        $inv = ([string](& $g $r 'ApplicationSource') -eq 'inventory')
        $keyApp = $(if ($inv) { $an } else { Get-SIRemediationTaskAppKeyName $an })
        $ak = $keyApp.ToLowerInvariant()
        if ($apps.Contains($ak) -and $apps[$ak].Name -cne $an) { $apps[$ak].Name = $keyApp }
        if (-not $apps.Contains($ak)) { $apps[$ak] = @{ KeyApp = $keyApp; Name = $an; Versions = (New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)); Paths = (New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::OrdinalIgnoreCase)); At = $null } }
        # the application's version (Defender's where it names the app, else the version folder): the task's Application version
        $av = Get-SIEvidenceApplicationVersion $r; if ($av) { [void]$apps[$ak].Versions.Add($av) }
        if ($fp) { [void]$apps[$ak].Paths.Add($fp) }
        $ct = & $g $r 'CollectionTime'
        if ($null -ne $ct -and "$ct" -ne '') { try { $t = [datetime]$ct; if ($null -eq $apps[$ak].At -or $t -gt $apps[$ak].At) { $apps[$ak].At = $t } } catch { } }
    }
    $res.DiskPaths = (@($all) -join ';')
    $res.PlainPaths = (@($plain) -join ';')
    $units = New-Object System.Collections.Generic.List[object]
    foreach ($a in $apps.Values) {
        # the key: the application's name only (never its version; unchanged); the name shown and the Application column: the
        # ONE tidy rule (Format-SIEvApplicationName, owner 2026-11-24 "make title tidied consistent") -- the same name from the
        # folder or the inventory, Title Case, no version in it
        # (#1373 a Defender recommendation names the software, not a version: "(bundles <product>)")
        $pv = ('{0} {1}' -f $Product, $Version).Trim()
        $keyName = ('Update {0} (bundles {1})' -f $a.KeyApp, $pv)
        $shown = Format-SIEvApplicationName $a.Name; if (-not $shown) { $shown = $a.Name }
        $name = ('Update {0} (bundles {1})' -f $shown, $pv)
        $units.Add([pscustomobject][ordered]@{ TaskKey = (Get-SIRemediationTaskKey -Kind 'bundled-upgrade' -Name $keyName); TaskName = $name; Application = $shown
                                               Paths = (@($a.Paths) -join ';'); EvidenceAt = $a.At; ApplicationVersion = (Join-SIEvVersions @($a.Versions)) })
    }
    $res.Units = $units.ToArray()
    $res
}

function Get-SIRemediationTaskSoftwareSql {
    <# The software units on each CI of the collection (@CollectionId, the signatures of build @BuildId): owner, product, vendor,
       version, and the CI's Defender device ids (';', in name order).
       #1431 SET-BASED, THREE STEPS (the same rows as the one statement before it, which ran for hours at a large install: its join
       compared each signature with a hash worked out per finding row -- the full lists read from the finding's document inside
       it -- so the server could neither seek nor hash on it and replayed every signature for every finding):
         1. each finding's signature worked out ONCE, one row per CI and signature, into an indexed working table
         2. the signatures' software units joined on plain equality (BuildId, SigHash: the working rows' own key)
         3. the CIs' Defender device ids aggregated once (one set over CiLink), joined once -- never a list read per row
       The working tables take the collation of the columns they come from (SELECT ... INTO), so DISTINCT and every join compare
       exactly as before. One code path at every size; no cap. #>
    # #1484 -Changes: only the CIs this build works out (the carried ones keep their tasks; their evidence is not read)
    param([switch]$Changes)
    $first = "SELECT DISTINCT LEFT(o.OwnerKey, 450) AS OwnerKey, CONVERT(binary(32), {SIG}) AS SigHash`nINTO #rtsf`nFROM sidata.Finding AS f`n" +
             (Get-SIRemediationTaskKeyApplySql) + "`nWHERE f.CollectionId = CONVERT(int, @CollectionId) AND f.RaFindingKey IS NOT NULL AND sp.P > 1;"
    if ($Changes) {
        # #1484 each finding's signature as the change inputs worked it out once (the same expression), of the CIs built this run
        $first = "SELECT DISTINCT rs.OwnerKey, rs.SigHash`nINTO #rtsf`nFROM sidata.RemediationTaskRowStage AS rs`nWHERE rs.BuildId = CONVERT(uniqueidentifier, @BuildId)" +
                 (Get-SIRemediationTaskDirtySql -Collection 'CONVERT(int, @CollectionId)' -Owner 'rs.OwnerKey') + ';'
    }
    @"
SET NOCOUNT ON;
IF OBJECT_ID('tempdb..#rtsf') IS NOT NULL DROP TABLE #rtsf;
IF OBJECT_ID('tempdb..#rtsu') IS NOT NULL DROP TABLE #rtsu;
$first
CREATE CLUSTERED INDEX CX_rtsf ON #rtsf (SigHash);
SELECT DISTINCT x.OwnerKey, s.Product, s.Vendor, s.Version
INTO #rtsu
FROM #rtsf AS x
JOIN sidata.RemediationTaskSig AS s ON s.BuildId = CONVERT(uniqueidentifier, @BuildId) AND s.SigHash = x.SigHash
WHERE s.Kind = N'software-upgrade' AND s.Product <> N'';
CREATE CLUSTERED INDEX CX_rtsu ON #rtsu (OwnerKey);
SELECT u.OwnerKey, u.Product, u.Vendor, u.Version,
       CASE WHEN u.OwnerKey LIKE N'asset:%' THEN LOWER(SUBSTRING(u.OwnerKey, 7, 450)) ELSE d.DeviceIds END AS DeviceIds
FROM #rtsu AS u
LEFT JOIN (SELECT l.CiId, STRING_AGG(CONVERT(nvarchar(max), LOWER(l.NativeId)), N';') WITHIN GROUP (ORDER BY LOWER(l.NativeId)) AS DeviceIds
           FROM sidata.CiLink AS l
           WHERE l.Provider = N'mde' AND EXISTS (SELECT 1 FROM #rtsu AS y WHERE y.OwnerKey = l.CiId)
           GROUP BY l.CiId) AS d ON d.CiId = u.OwnerKey
ORDER BY u.OwnerKey COLLATE Latin1_General_BIN2;
DROP TABLE #rtsf;
DROP TABLE #rtsu;
"@
}

function Get-SIRemediationTaskStageSql {
    <# The build's working rows: -Part sig (@rows: [{h,u,k,n,d,p,v,r}]) | split (@rows: [{o,p,v,r,keep,k,n,a,x,t}]) | clear (THIS
       build's rows, @BuildId) | orphans (the rows of builds that ended without clearing theirs -- run ONLY while this build
       holds the build lock, and only rows written at least a day ago: no build runs that long, so never a running build's). #>
    param([Parameter(Mandatory)][ValidateSet('sig', 'split', 'clear', 'orphans')][string]$Part)
    switch ($Part) {
        'sig' { @'
INSERT sidata.RemediationTaskSig (BuildId, SigHash, UnitNo, TaskKey, TaskName, Kind, Product, Vendor, Version)
SELECT CONVERT(uniqueidentifier, @BuildId), CONVERT(binary(32), j.h, 2), j.u, j.k, j.n, j.d, ISNULL(j.p, N''), ISNULL(j.v, N''), ISNULL(j.r, N'')
FROM OPENJSON(@rows) WITH (h varchar(64) '$.h', u int '$.u', k nvarchar(max) '$.k', n nvarchar(max) '$.n', d nvarchar(32) '$.d',
                           p nvarchar(400) '$.p', v nvarchar(400) '$.v', r nvarchar(400) '$.r') AS j;
'@ }
        'split' { @'
INSERT sidata.RemediationTaskSplit (BuildId, ComboHash, OwnerKey, KeepPlain, TaskKey, TaskName, Application, Paths, EvidenceAt, PlainPaths, ApplicationVersion)
SELECT CONVERT(uniqueidentifier, @BuildId), HASHBYTES('SHA2_256', CONCAT(j.o, NCHAR(31), ISNULL(j.v, N''), NCHAR(31), j.p, NCHAR(31), j.r)), j.o, j.keep,
       j.k, j.n, j.a, j.x, TRY_CONVERT(datetime2(3), j.t, 127), NULLIF(j.pp, N''), NULLIF(j.av, N'')
FROM OPENJSON(@rows) WITH (o nvarchar(450) '$.o', p nvarchar(400) '$.p', v nvarchar(400) '$.v', r nvarchar(400) '$.r', keep bit '$.keep',
                           k nvarchar(max) '$.k', n nvarchar(max) '$.n', a nvarchar(max) '$.a', x nvarchar(max) '$.x', t nvarchar(40) '$.t',
                           pp nvarchar(max) '$.pp', av nvarchar(max) '$.av') AS j;
'@ }
        'clear' { 'DELETE FROM sidata.RemediationTaskSplit WHERE BuildId = CONVERT(uniqueidentifier, @BuildId); DELETE FROM sidata.RemediationTaskSig WHERE BuildId = CONVERT(uniqueidentifier, @BuildId);' }
        'orphans' { 'DELETE FROM sidata.RemediationTaskSplit WHERE BuildId <> CONVERT(uniqueidentifier, @BuildId) AND CreatedAt < DATEADD(hour, -24, SYSUTCDATETIME()); DELETE FROM sidata.RemediationTaskSig WHERE BuildId <> CONVERT(uniqueidentifier, @BuildId) AND CreatedAt < DATEADD(hour, -24, SYSUTCDATETIME());' }
    }
}

function Get-SIRemediationTaskContextSql {
    <#
        PURE. #1367 THE TASK'S CONTEXT FOR A TICKET (owner 2026-11-25: "i want the have as much context in the tasks as possible,
        as it is being sent to servicenow" / "and other ticket systems" / "the actual solution is to update azure monitor agent"):
        the statements of ONE range inside the build (#out holds the range's tasks; #l / #t this collection's units; #p the
        base's tasks), written once here so every output that carries tasks maps the same typed columns:
          * a task worked out now, or carried without a context yet (#cs): its findings (#cx) read by their clustered key --
            the recommended update(s) and remediation (each distinct text once), every CVE id, any exploit, the end of support,
            the earliest due date and first detection, "Within Accepted Lifecycle"; the paths where its product was found; its
            CI's type, OS, IP address, environment and exposure; the evidence of #1364 (sidata.FindingEvidence, when there);
          * WHAT TO DO in words -- for a library bundled in an application the APPLICATION comes first (its version, where it is
            installed), the library and its CVEs are the reason: never a bare "Update <library>";
          * a carried task keeps the context it had (nothing about it was read again);
          * ContextHash over all of it (never part of RowHash).
        Set-based, a range at a time; no JSON is read.
    #>
    $whyCves = "CASE WHEN o.Cves > 0 THEN CONCAT(N', which has ', o.Cves, CASE WHEN o.Cves = 1 THEN N' CVE' ELSE N' CVEs' END, CASE WHEN NULLIF(o.CveList, N'') IS NOT NULL THEN N': ' + o.CveList END) END"
    $whyPlain = "CASE WHEN o.Cves > 0 THEN CONCAT(N' Why: ', o.Cves, CASE WHEN o.Cves = 1 THEN N' CVE' ELSE N' CVEs' END, CASE WHEN NULLIF(o.CveList, N'') IS NOT NULL THEN N' (' + o.CveList + N')' END, N', highest severity ', ISNULL(o.HighestSeverity, N'unknown'), N'.')" +
                " ELSE CONCAT(N' Why: ', o.Findings, CASE WHEN o.Findings = 1 THEN N' finding' ELSE N' findings' END, N', highest severity ', ISNULL(o.HighestSeverity, N'unknown'), N'.') END"
    $text = @'
-- #1367 the tasks whose context is worked out now: every task of this collection, and a carried one that has none yet
INSERT #cs (TaskId) SELECT o.TaskId FROM #out AS o LEFT JOIN #p AS p ON p.TaskId = o.TaskId WHERE o.InThisCollection = 1 OR p.ContextHash IS NULL;
-- a carried task keeps the context it had
UPDATE o SET WhatToDo = p.WhatToDo, RecommendedUpdate = p.RecommendedUpdate, RemediationSteps = p.RemediationSteps, CveList = p.CveList, ExploitAvailable = p.ExploitAvailable,
             EndOfSupport = p.EndOfSupport, EndOfSupportDate = p.EndOfSupportDate, DueDate = p.DueDate, FirstDetected = p.FirstDetected, WithinAcceptedLifecycle = p.WithinAcceptedLifecycle,
             DetectedPaths = p.DetectedPaths, AssetType = p.AssetType, AssetOs = p.AssetOs, AssetIp = p.AssetIp, AssetEnvironment = p.AssetEnvironment, InternetExposed = p.InternetExposed,
             AlsoReportedBy = p.AlsoReportedBy, ContextHash = p.ContextHash
FROM #out AS o JOIN #p AS p ON p.TaskId = o.TaskId
WHERE NOT EXISTS (SELECT 1 FROM #cs AS s WHERE s.TaskId = o.TaskId);
-- the findings behind each: a task of this collection, its findings now; a carried one, its links' findings in the base
INSERT #cx (TaskId, Cid, FindingId, Ok, Fk)
SELECT t.TaskId, @c, l.FindingId, MAX(l.OwnerKey), MAX(l.FindingKey) FROM #l AS l JOIN #t AS t ON t.OwnerKey = l.OwnerKey AND t.TaskKey = l.TaskKey JOIN #cs AS s ON s.TaskId = t.TaskId
GROUP BY t.TaskId, l.FindingId;
INSERT #cx (TaskId, Cid, FindingId, Ok, Fk)
SELECT o.TaskId, @b, pl.FindingId, MAX(pl.OwnerKey), MAX(pl.FindingKey)
FROM #out AS o JOIN #cs AS s ON s.TaskId = o.TaskId
JOIN sidata.RemediationTaskFinding AS pl ON pl.CollectionId = @b AND pl.TaskId = o.TaskId
WHERE o.InThisCollection = 0 AND pl.FindingId IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM #cx AS y WHERE y.TaskId = o.TaskId AND y.Cid = @b AND y.FindingId = pl.FindingId)
GROUP BY o.TaskId, pl.FindingId;
-- #1388 THE DUE DATE (owner 2026-11-25 "Provider's date wins if set"): the provider's own due date (si_fix_due_date, Defender for
-- Cloud governance) where it is set; the finding model's (sidata.CiFindingState.DueAt, the days to fix) for the rest
UPDATE x SET RaKey = f.RaFindingKey, Cve = CASE WHEN UPPER(f.Cve) LIKE N'CVE-%' THEN UPPER(f.Cve) END, Upd = NULLIF(LTRIM(RTRIM(f.FixRecommendedUpdate)), N''),
             Rem = NULLIF(LTRIM(RTRIM(COALESCE(NULLIF(f.FixRemediationFull, N''), f.FixRemediation))), N''), Ex = f.HasExploit, EosS = NULLIF(LTRIM(RTRIM(f.EosStatus)), N''),
             EosD = f.EosDate, Due = COALESCE(f.FixDueDate, st.DueAt), FirstAt = f.SourceFirstDetected,
             Life = CASE WHEN x.Cid = @c AND @life = 1 THEN CASE WHEN EXISTS (SELECT 1 FROM sidata.FindingLifecycleRisk AS lr WHERE lr.CollectionId = @c AND lr.FindingId = x.FindingId) THEN 1 ELSE 0 END END
FROM #cx AS x JOIN sidata.Finding AS f ON f.CollectionId = x.Cid AND f.FindingId = x.FindingId
LEFT JOIN sidata.CiFindingState AS st ON st.OwnerKey = x.Ok AND st.FindingKey = x.Fk;
UPDATE o SET
       CveList = (SELECT STRING_AGG(CONVERT(nvarchar(max), d.V), N', ') WITHIN GROUP (ORDER BY d.V) FROM (SELECT DISTINCT x.Cve AS V FROM #cx AS x WHERE x.TaskId = o.TaskId AND x.Cve IS NOT NULL) AS d),
       RecommendedUpdate = (SELECT STRING_AGG(CONVERT(nvarchar(max), d.V), N'; ') WITHIN GROUP (ORDER BY d.V) FROM (SELECT DISTINCT x.Upd AS V FROM #cx AS x WHERE x.TaskId = o.TaskId AND x.Upd IS NOT NULL) AS d),
       RemediationSteps = (SELECT STRING_AGG(d.V, NCHAR(10)) WITHIN GROUP (ORDER BY d.H)
                           FROM (SELECT HASHBYTES('SHA2_256', x.Rem) AS H, MAX(x.Rem) AS V FROM #cx AS x WHERE x.TaskId = o.TaskId AND x.Rem IS NOT NULL GROUP BY HASHBYTES('SHA2_256', x.Rem)) AS d),
       EndOfSupport = (SELECT STRING_AGG(CONVERT(nvarchar(max), d.V), N'; ') WITHIN GROUP (ORDER BY d.V) FROM (SELECT DISTINCT x.EosS AS V FROM #cx AS x WHERE x.TaskId = o.TaskId AND x.EosS IS NOT NULL) AS d),
       ExploitAvailable = a.Ex, EndOfSupportDate = a.EosD, DueDate = a.Due, FirstDetected = a.FirstAt,
       WithinAcceptedLifecycle = CASE a.Life WHEN 1 THEN N'yes' WHEN 0 THEN N'no' END
FROM #out AS o JOIN #cs AS s ON s.TaskId = o.TaskId
OUTER APPLY (SELECT CONVERT(bit, MAX(CONVERT(tinyint, x.Ex))) AS Ex, MIN(x.EosD) AS EosD, MIN(x.Due) AS Due, MIN(x.FirstAt) AS FirstAt, CONVERT(bit, MAX(CONVERT(tinyint, x.Life))) AS Life
             FROM #cx AS x WHERE x.TaskId = o.TaskId) AS a;
-- where its product was found on the CI: its own paths, else the CI's Defender evidence of that product and version (the task
-- page's "Detected paths", every path in full)
UPDATE o SET DetectedPaths = COALESCE(NULLIF(o.ApplicationPaths, N''), ev.P)
FROM #out AS o JOIN #cs AS s ON s.TaskId = o.TaskId
OUTER APPLY (SELECT STRING_AGG(CAST(q.FullPath AS nvarchar(max)), N';') WITHIN GROUP (ORDER BY q.FullPath) AS P
             FROM (SELECT DISTINCT e.FullPath
                   FROM sidata.CiLink AS dpl
                   JOIN sidata.SoftwareEvidence AS e ON e.DeviceId = LOWER(dpl.NativeId)
                   WHERE NULLIF(o.ApplicationPaths, N'') IS NULL AND o.Product IS NOT NULL AND dpl.CiId = o.OwnerKey AND dpl.Provider = N'mde'
                     AND e.Product = o.Product AND e.PathType = N'disk' AND (o.Version IS NULL OR e.Version = o.Version)) AS q) AS ev;
-- the CI's values
UPDATE o SET AssetType = NULLIF(LTRIM(RTRIM(ci.AssetType)), N''),
             AssetOs = NULLIF(LTRIM(RTRIM(CONCAT(ci.OsName, CASE WHEN NULLIF(LTRIM(RTRIM(ci.OsVersion)), N'') IS NOT NULL AND CHARINDEX(LTRIM(RTRIM(ci.OsVersion)), ISNULL(ci.OsName, N'')) = 0 THEN N' ' + LTRIM(RTRIM(ci.OsVersion)) END))), N''),
             AssetIp = NULLIF(LTRIM(RTRIM(ci.IpAddress)), N''),
             AssetEnvironment = COALESCE(NULLIF(LTRIM(RTRIM(ci.Environment)), N''), NULLIF(LTRIM(RTRIM(ci.CmdbEnvironment)), N''), NULLIF(LTRIM(RTRIM(ci.ServiceEnvironment)), N'')),
             InternetExposed = ci.InternetExposed
FROM #out AS o JOIN #cs AS s ON s.TaskId = o.TaskId JOIN sidata.Ci AS ci ON ci.CiId = o.CiId;
-- #1364's evidence: the same weakness reported by another source, folded onto one of the task's findings (when that table is there)
IF OBJECT_ID('sidata.FindingEvidence') IS NOT NULL
    EXEC sys.sp_executesql N'UPDATE o SET AlsoReportedBy = (SELECT STRING_AGG(CONVERT(nvarchar(max), d.T), N''; '') WITHIN GROUP (ORDER BY d.T)
        FROM (SELECT DISTINCT CONCAT(ISNULL(NULLIF(LTRIM(RTRIM(e.ReportName)), N''''), N''another source''), N'': '', ISNULL(NULLIF(LTRIM(RTRIM(e.Title)), N''''), e.ConfigurationId)) AS T
              FROM #cx AS x JOIN sidata.FindingEvidence AS e ON e.CollectionId = x.Cid AND e.CanonicalKey = x.RaKey
              WHERE x.TaskId = o.TaskId AND x.RaKey IS NOT NULL) AS d)
    FROM #out AS o JOIN #cs AS s ON s.TaskId = o.TaskId;';
-- WHAT TO DO, in words: the application first for a bundled library; the CVEs (or the findings) are the reason
UPDATE o SET WhatToDo = CASE
    WHEN o.Kind = N'bundled-upgrade' THEN CONCAT(N'Update ', COALESCE(NULLIF(o.Application, N''), N'the application that bundles ' + ISNULL(o.Product, N'the library')),
         CASE WHEN NULLIF(o.ApplicationVersion, N'') IS NOT NULL THEN CONCAT(N' (version ', o.ApplicationVersion, N')') END,
         CASE WHEN NULLIF(o.ApplicationPaths, N'') IS NOT NULL THEN CONCAT(N', installed at ', REPLACE(o.ApplicationPaths, N';', N'; ')) END,
         N'. Why: it bundles ', ISNULL(o.Product, N'a library'), CASE WHEN NULLIF(o.Version, N'') IS NOT NULL THEN N' ' + o.Version END, {WHYCVES},
         N'. The fix comes from the vendor of ', COALESCE(NULLIF(o.Application, N''), N'that application'), N': update the application, not the library on its own.')
    WHEN o.Kind = N'software-upgrade' THEN CONCAT(N'Update ', COALESCE(NULLIF(o.Product, N''), o.TaskName), CASE WHEN NULLIF(o.Version, N'') IS NOT NULL THEN N' ' + o.Version END,
         CASE WHEN NULLIF(o.Vendor, N'') IS NOT NULL THEN N' (' + o.Vendor + N')' END, N' to a fixed version',
         CASE WHEN NULLIF(o.RecommendedUpdate, N'') IS NOT NULL THEN CONCAT(N' (recommended: ', o.RecommendedUpdate, N')') END,
         CASE WHEN NULLIF(o.DetectedPaths, N'') IS NOT NULL THEN CONCAT(N', installed at ', REPLACE(o.DetectedPaths, N';', N'; ')) END, N'.', {WHYPLAIN})
    WHEN o.Kind = N'security-update' THEN CONCAT(N'Install the security update ', o.TaskName, N'.', {WHYPLAIN})
    ELSE CONCAT(o.TaskName, CASE WHEN RIGHT(RTRIM(o.TaskName), 1) IN (N'.', N'!', N'?') THEN N'' ELSE N'.' END, {WHYPLAIN}) END
FROM #out AS o JOIN #cs AS s ON s.TaskId = o.TaskId;
UPDATE o SET ContextHash = HASHBYTES('SHA2_256', CONCAT(o.WhatToDo, NCHAR(31), o.RecommendedUpdate, NCHAR(31), o.RemediationSteps, NCHAR(31), o.CveList, NCHAR(31),
             CONVERT(nvarchar(1), o.ExploitAvailable), NCHAR(31), o.EndOfSupport, NCHAR(31), CONVERT(nvarchar(30), o.EndOfSupportDate, 126), NCHAR(31),
             CONVERT(nvarchar(30), o.DueDate, 126), NCHAR(31), CONVERT(nvarchar(30), o.FirstDetected, 126), NCHAR(31), o.WithinAcceptedLifecycle, NCHAR(31), o.DetectedPaths, NCHAR(31),
             o.AssetType, NCHAR(31), o.AssetOs, NCHAR(31), o.AssetIp, NCHAR(31), o.AssetEnvironment, NCHAR(31), CONVERT(nvarchar(1), o.InternetExposed), NCHAR(31), o.AlsoReportedBy, NCHAR(31),
             o.HighestRiskRating, NCHAR(31), CONVERT(nvarchar(40), o.MaxWeightedRisk, 2), NCHAR(31), o.SecurityDomain))
FROM #out AS o JOIN #cs AS s ON s.TaskId = o.TaskId;
'@
    $text.Replace('{WHYCVES}', $whyCves).Replace('{WHYPLAIN}', $whyPlain)
}

function Get-SIRemediationTaskBuildSql {
    <#
        THE BUILD of one collection (@CollectionId) over its base (@BaseId, '' = none -- a first build), the signatures and the
        bundled splits of build @BuildId: the tasks and their links worked out, the lifecycle applied, both tables of the
        collection replaced a range of CIs at a time (each range one short transaction; @FirstTake its first size, measured
        from there) and Collection.RemediationTasksAt stamped after the last range. @HoldOwners (JSON list): the owners whose
        evidence could not be read -- held as they are. Answers one row: Tasks, Open, Closed, NewlyClosed, Kept, Reopened,
        Links, Findings, NoTask, WriteRanges, Held. -Fields: the signature's fields (Get-SIRemediationTaskSigExpr).
    #>
    param([Parameter(Mandatory)][string[]]$Fields,
          # #1484 the build from changes (SI_Data_OneModel on): CIs whose inputs did not change are carried (Get-SIRemediationTaskChangeParts)
          [switch]$Changes)
    $sig = Get-SIRemediationTaskSigExpr -Fields $Fields
    $combo = { param($o, $v, $p, $r) "HASHBYTES('SHA2_256', CONCAT($o, NCHAR(31), ISNULL($v, N''), NCHAR(31), $p, NCHAR(31), $r))" }
    $hashCols = "CONCAT(o.TaskName, NCHAR(31), o.Kind, NCHAR(31), ISNULL(o.Product, N''), NCHAR(31), ISNULL(o.Vendor, N''), NCHAR(31), ISNULL(o.Version, N''), NCHAR(31), ISNULL(o.Application, N''), NCHAR(31), ISNULL(o.ApplicationPaths, N''), NCHAR(31), o.Findings, NCHAR(31), o.Cves, NCHAR(31), ISNULL(o.HighestSeverity, N''), NCHAR(31), ISNULL(CONVERT(nvarchar(40), o.MaxRiskScore, 2), N''), NCHAR(31), ISNULL(CONVERT(nvarchar(4), o.Tier), N''), NCHAR(31), ISNULL(o.CiOwner, N''), NCHAR(31), ISNULL(o.CiDepartment, N''), NCHAR(31), ISNULL(o.CmdbId, N''), NCHAR(31), o.State, NCHAR(31), ISNULL(o.ClosedWhy, N''), NCHAR(31), ISNULL(CONVERT(nvarchar(30), o.ClosedAt, 126), N''), NCHAR(31), CONVERT(nvarchar(30), o.FirstSeen, 126), NCHAR(31), o.ReopenCount, CASE WHEN o.ApplicationVersion IS NULL THEN N'' ELSE CONCAT(NCHAR(31), o.ApplicationVersion) END)"
    $text = @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @c INT = CONVERT(int, @CollectionId), @b INT = TRY_CONVERT(int, NULLIF(@BaseId, N'')), @bid UNIQUEIDENTIFIER = CONVERT(uniqueidentifier, @BuildId),
        @keep INT = CONVERT(int, @KeepClosedDays), @mass INT = ISNULL(TRY_CONVERT(int, NULLIF(@MinAssets, N'')), 5);
IF @mass < 1 SET @mass = 1;
DECLARE @ct DATETIME2(3) = (SELECT CollectionTime FROM sidata.Collection WHERE CollectionId = @c);
-- THE BUILD LOCK IS PROVEN before anything is written (and again before every range below): it is held by this build's own
-- session; a lock that could be granted now means that session is gone -- the build stops, nothing more is written
IF APPLOCK_TEST(N'public', N'si-remediation-task-build', N'Exclusive', N'Session') = 1 THROW 51277, N'the build lock was lost -- nothing is written this run', 1;
DECLARE @now DATETIME2(3) = SYSUTCDATETIME();
-- where the build's time goes (ms since the start, per phase -- returned as BuildPhases)
DECLARE @ph NVARCHAR(400) = N'', @pt DATETIME2(3) = SYSUTCDATETIME();
-- the reports of this collection that are COMPLETE (a run whose incompleteness is not one named report: none)
DECLARE @runOk BIT = ISNULL((SELECT CASE WHEN NULLIF(x.RaPartialReason, N'') IS NULL OR x.RaPartialScope = N'reports' THEN 1 ELSE 0 END FROM sidata.Collection AS x WHERE x.CollectionId = @c), 0);
CREATE TABLE #rep (ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
IF @runOk = 1 AND OBJECT_ID('sidata.RaReportStatus') IS NOT NULL
    INSERT #rep (ReportName) SELECT DISTINCT s.ReportName FROM sidata.RaReportStatus AS s WHERE s.CollectionTime = @ct AND s.Grain = N'Detailed' AND s.State = N'Complete';
-- ONE CODE PATH FOR EVERY SIZE: THE TASKS ARE WORKED OUT AND WRITTEN A RANGE OF CIs AT A TIME. Every rule below decides per CI
-- (its findings, its base tasks, its evidence), so a range of CIs gives exactly the rows the whole collection would -- and what
-- the server holds at once (tempdb, sorts, memory) is one range, never the collection. The collection's findings are listed
-- once by CI (narrow: CI + finding id); each range reads its own findings by id.
CREATE TABLE #fo (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingId BIGINT NOT NULL);
INSERT #fo (OwnerKey, FindingId)
SELECT LEFT(o.OwnerKey, 450), f.FindingId
FROM sidata.Finding AS f
{APPLY}
WHERE f.CollectionId = @c AND f.RaFindingKey IS NOT NULL AND sp.P > 1{CH_FO};
CREATE CLUSTERED INDEX CX_fo ON #fo (OwnerKey);
-- the owners whose software evidence could not be read this run (a page of the evidence read failed): UNKNOWN -- held
CREATE TABLE #hold (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
INSERT #hold (OwnerKey) SELECT DISTINCT LEFT(j.[value], 450) FROM OPENJSON(ISNULL(NULLIF(@HoldOwners, N''), N'[]')) AS j WHERE j.[value] IS NOT NULL;
-- the CIs, in key order: this collection's findings, the base's tasks, and what this collection already has (written before)
CREATE TABLE #w (Rn INT IDENTITY(1, 1) NOT NULL PRIMARY KEY, OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL UNIQUE);
INSERT #w (OwnerKey) SELECT x.OwnerKey FROM (SELECT OwnerKey FROM #fo UNION SELECT OwnerKey FROM sidata.RemediationTask WHERE CollectionId = @b
                                             UNION SELECT OwnerKey FROM sidata.RemediationTask WHERE CollectionId = @c
                                             UNION SELECT OwnerKey FROM sidata.RemediationTaskFinding WHERE CollectionId = @c{CH_W}) AS x ORDER BY x.OwnerKey;
CREATE TABLE #wk (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
-- the working tables of ONE range (emptied for each)
-- the findings of the range: owner, key, signature; Own = this run's own row in a complete report
CREATE TABLE #f (FindingId BIGINT NOT NULL PRIMARY KEY, OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL,
                 SigHash BINARY(32) NOT NULL, AssetKey NVARCHAR(400) NULL, AssetName NVARCHAR(400) NULL, CmdbName NVARCHAR(400) NULL, Cve NVARCHAR(256) NULL,
                 Title NVARCHAR(1000) NULL, SevRank TINYINT NOT NULL, RiskScore FLOAT NULL, Weighted FLOAT NULL, Tier TINYINT NULL, SecurityDomain NVARCHAR(128) NULL,
                 DepartmentId INT NULL, Own BIT NOT NULL, Exempt BIT NOT NULL,
                 -- #1283 the finding-level values the task reports filter and group by (copied to the links)
                 RatingRank TINYINT NOT NULL, RiskRating NVARCHAR(16) NULL, Category NVARCHAR(256) NULL, Subcategory NVARCHAR(256) NULL,
                 -- #1403 the finding's affected software lists are NOT complete (the source listed more than SI keeps, or a list was cut)
                 ListsCut BIT NOT NULL);
CREATE INDEX IX_f ON #f (OwnerKey, FindingKey) INCLUDE (Own, Exempt);
-- the owners of the range: the CI's lifecycle -- active | retired | hold (not seen, frozen, gone, or its evidence not read this run)
CREATE TABLE #o (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Lc NVARCHAR(16) NOT NULL, CiId NVARCHAR(64) NULL,
                 CiOwner NVARCHAR(400) NULL, CiDept NVARCHAR(400) NULL, CmdbId NVARCHAR(256) NULL);
-- the base's tasks of the range (by task, and by CI: the units below ask, per finding, whether the base has that copy as
-- an open bundled task -- a seek per CI, never a scan of every base task per finding)
SELECT TOP (0) p.* INTO #p FROM sidata.RemediationTask AS p;
CREATE UNIQUE CLUSTERED INDEX CX_p ON #p (TaskId);
CREATE INDEX IX_p_owner ON #p (OwnerKey, Kind, State) INCLUDE (Product, Version);
-- the units of every finding of an ACTIVE CI: its signature's tasks; a software unit whose evidence was read: its bundled tasks,
-- and its own task only when a copy is not bundled. A name equal to the asset's own name is never a task. A software unit whose
-- evidence has no disk path this run (none read, or a registry row only) while the base has its copy as a BUNDLED task gets no
-- plain task: where that copy is is not known this run (the bundled task is kept as it was) -- never a guessed second task.
CREATE TABLE #l (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, TaskKey NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL, TaskName NVARCHAR(MAX) NOT NULL,
                 Kind NVARCHAR(32) NOT NULL, Product NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL, Vendor NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL,
                 Version NVARCHAR(400) COLLATE DATABASE_DEFAULT NOT NULL, Application NVARCHAR(MAX) NULL, Paths NVARCHAR(MAX) NULL, EvidenceAt DATETIME2(3) NULL,
                 FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, FindingId BIGINT NOT NULL, AppVersion NVARCHAR(MAX) NULL);
CREATE INDEX IX_l ON #l (OwnerKey, FindingKey) INCLUDE (Product, Version);
-- the tasks worked out from this collection
CREATE TABLE #t (TaskId BINARY(32) NOT NULL PRIMARY KEY, OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, TaskKey NVARCHAR(MAX) COLLATE DATABASE_DEFAULT NOT NULL,
                 TaskName NVARCHAR(MAX) NOT NULL, Kind NVARCHAR(32) NOT NULL, Product NVARCHAR(400) NULL, Vendor NVARCHAR(400) NULL, Version NVARCHAR(400) NULL,
                 Application NVARCHAR(MAX) NULL, Paths NVARCHAR(MAX) NULL, EvidenceAt DATETIME2(3) NULL, Findings INT NOT NULL, Cves INT NOT NULL, SevRank TINYINT NULL,
                 MaxRisk FLOAT NULL, MaxWeighted FLOAT NULL, Tier TINYINT NULL, Doms INT NOT NULL, Dom NVARCHAR(128) NULL, Depts INT NOT NULL, Dept INT NULL,
                 AssetKey NVARCHAR(400) NULL, AssetName NVARCHAR(400) NULL, RatingRank TINYINT NULL, AppVersion NVARCHAR(MAX) NULL, ListsCut BIT NULL);
-- the links of those tasks (one per task and finding key)
CREATE TABLE #k (TaskId BINARY(32) NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL,
                 FindingId BIGINT NOT NULL, Cve NVARCHAR(256) NULL, Title NVARCHAR(1000) NULL, SevRank TINYINT NULL, RiskScore FLOAT NULL, Version NVARCHAR(400) NULL,
                 RiskRating NVARCHAR(16) NULL, Category NVARCHAR(256) NULL, Subcategory NVARCHAR(256) NULL, SecurityDomain NVARCHAR(128) NULL, Weighted FLOAT NULL, Tier TINYINT NULL,
                 PRIMARY KEY (TaskId, FindingKey));
-- #1283 what this build opened and closed, per tool (added up range by range: the collection's trend rows)
CREATE TABLE #tr (Channel NVARCHAR(32) NOT NULL, Opened INT NOT NULL, ClosedFixed INT NOT NULL, ClosedOther INT NOT NULL);
-- THE BASE'S OPEN TASKS NOT WORKED OUT NOW (on an active CI): what each of their findings is now. "fixed" ONLY ON POSITIVE
-- EVIDENCE that the finding is gone -- never because a task with the same key did not come out this run:
--   fixed    the finding is gone and the finding lifecycle closed it as remediated (complete runs); or -- a BUNDLED task --
--            the finding is still there, the software evidence of that copy on this CI was READ this run WITH its paths on
--            disk, and none of the task's paths holds that library version any more (the application no longer bundles it)
--   retired / report   closed as asset retired / report changed by the lifecycle
--   leftout  closed by the lifecycle because the customer's own list or rule leaves it out (LeftOutBy says which one)
--   changed  the finding is still there (in a complete report) but no task with this key comes out now: its version moved or
--            went blank, the grouping rule now names another task or none, the name is now the asset's own; a bundled copy
--            whose paths still hold the library under another application's name
--   unknown  anything else -- kept as it was: absent but not closed, seen only in an incomplete report or carried; a bundled
--            copy whose evidence was not read, or was read without a path on disk (a registry row only); a task written with a
CREATE TABLE #ls (TaskId BINARY(32) NOT NULL, St NVARCHAR(16) NOT NULL);
CREATE TABLE #d (TaskId BINARY(32) NOT NULL PRIMARY KEY, Unknown INT NOT NULL, Fixed INT NOT NULL, Retired INT NOT NULL, Report INT NOT NULL, Exempted INT NOT NULL, LeftOut INT NOT NULL, N INT NOT NULL,
                 -- #1403 links held because the finding's affected software lists are not complete this run
                 HeldLists INT NOT NULL);
-- THE COLLECTION'S TASKS: the ones worked out now (open; reopened when the base had them closed) + the base's tasks not worked
-- out now (closed by the rules above, or carried as they were) + the base's closed tasks within the retention
SELECT TOP (0) CAST(NULL AS NVARCHAR(16)) AS Src, p.* INTO #out FROM #p AS p;
CREATE UNIQUE CLUSTERED INDEX CX_out ON #out (TaskId);
-- #1367 THE TASK'S CONTEXT FOR A TICKET (one range at a time, like everything above): the tasks whose context is worked out now
-- (#cs: every task worked out from this collection, and a carried one that has none yet), the findings behind it (#cx: a task
-- worked out now, its findings of this collection; a carried one, its links' findings in the base), each by its clustered key
CREATE TABLE #cs (TaskId BINARY(32) NOT NULL PRIMARY KEY);
CREATE TABLE #cx (TaskId BINARY(32) NOT NULL, Cid INT NOT NULL, FindingId BIGINT NOT NULL, RaKey NVARCHAR(900) COLLATE DATABASE_DEFAULT NULL, Cve NVARCHAR(100) COLLATE DATABASE_DEFAULT NULL,
                  Upd NVARCHAR(1000) COLLATE DATABASE_DEFAULT NULL, Rem NVARCHAR(MAX) NULL, Ex BIT NULL, EosS NVARCHAR(400) COLLATE DATABASE_DEFAULT NULL, EosD DATETIME2(3) NULL,
                  Due DATETIME2(3) NULL, FirstAt DATETIME2(3) NULL, Life BIT NULL, Ok NVARCHAR(450) COLLATE DATABASE_DEFAULT NULL, Fk NVARCHAR(256) COLLATE DATABASE_DEFAULT NULL,
                  PRIMARY KEY (TaskId, Cid, FindingId));
-- "Within Accepted Lifecycle" only for a collection whose lifecycle rows are written (the key figures' marker, as the pages read it)
DECLARE @life BIT = 0;
DECLARE @wasBuilt BIT = CASE WHEN EXISTS (SELECT 1 FROM sidata.Collection AS wb WHERE wb.CollectionId = @c AND wb.RemediationTasksAt IS NOT NULL) THEN 1 ELSE 0 END;
IF EXISTS (SELECT 1 FROM sidata.KeyFigure AS kf WHERE kf.CollectionId = @c AND kf.Block = N'meta' AND kf.Figure = N'lifecycle_rows') SET @life = 1;
{CH_DECL}
-- the run's totals, added up range by range (the CIs of two ranges never overlap)
DECLARE @nHeldLists INT = 0;
DECLARE @nTasks INT = 0, @nOpen INT = 0, @nClosed INT = 0, @nNewlyClosed INT = 0, @nKept INT = 0, @nReopened INT = 0, @nFindings INT = 0, @noTask INT = 0,
        @nOwn INT = 0, @states NVARCHAR(MAX) = NULL;
DECLARE @msF BIGINT = 0, @msU BIGINT = 0, @msT BIGINT = 0, @msB BIGINT = 0, @msO BIGINT = 0, @msW BIGINT = 0, @tp DATETIME2(3);
-- THE WRITE, A RANGE OF OWNERS AT A TIME: each range (the CIs in key order) is its own short transaction -- its old task and link
-- rows deleted and its new ones inserted together -- so the locks stay at row / page level and the log is bounded, and every CI
-- shows either its old set or its new one, never half. The range is sized by measuring (about two seconds of work), never a
-- fixed limit. The collection is marked built (RemediationTasksAt -- what the outputs and the hand-off read) only after the
-- last range; a write that stops part-way leaves it unmarked and the next run writes it again, range by range.
DECLARE @wn INT = (SELECT COUNT(*) FROM #w), @lo INT = 1, @take INT = ISNULL(TRY_CONVERT(int, NULLIF(@FirstTake, N'')), 0), @t0 DATETIME2(3), @ms INT, @ranges INT = 0, @maxTake INT = 0;
IF @take < 1 SET @take = 256;
SET @ph = @ph + N'list=' + CONVERT(nvarchar(12), DATEDIFF(millisecond, @pt, SYSUTCDATETIME())) + N';';
WHILE @lo <= @wn
BEGIN
    IF APPLOCK_TEST(N'public', N'si-remediation-task-build', N'Exclusive', N'Session') = 1 THROW 51277, N'the build lock was lost part-way -- the collection is not marked built; the next run writes it again', 1;
    SET @t0 = SYSUTCDATETIME(); SET @tp = @t0;
    TRUNCATE TABLE #wk; TRUNCATE TABLE #f; TRUNCATE TABLE #o; TRUNCATE TABLE #p; TRUNCATE TABLE #l; TRUNCATE TABLE #t; TRUNCATE TABLE #k;
    TRUNCATE TABLE #ls; TRUNCATE TABLE #d; TRUNCATE TABLE #out; TRUNCATE TABLE #cs; TRUNCATE TABLE #cx;
{CH_WK}
    INSERT #f
SELECT f.FindingId, LEFT(o.OwnerKey, 450), k.FKey, {CH_FSIG}, f.AssetKey, f.AssetName, COALESCE(NULLIF(f.ContextCmdbName, N''), f.CmdbName),
       CASE WHEN k.Typ = N'cve' THEN UPPER(k.FKey) END, f.Title,
       CASE LOWER(LTRIM(RTRIM(f.Severity))) WHEN N'very high' THEN 4 WHEN N'critical' THEN 4 WHEN N'high' THEN 3 WHEN N'medium-high' THEN 2
            WHEN N'medium' THEN 2 WHEN N'moderate' THEN 2 WHEN N'low' THEN 1 ELSE 0 END,
       f.RiskScore, ISNULL(f.RiskScoreWeighted, f.RiskScore), f.Tier, f.SecurityDomain, f.DepartmentId,
       CASE WHEN f.CarriedFrom IS NULL AND EXISTS (SELECT 1 FROM #rep AS r WHERE r.ReportName = f.ReportName) THEN 1 ELSE 0 END,
       CASE WHEN f.ExemptionId IS NULL THEN 0 ELSE 1 END,
       {RATINGRANK_F}, {RATINGTEXT_F}, f.Category, f.Subcategory,
       {LISTSCUT_F}
FROM #fo AS x
    JOIN #wk AS wf ON wf.OwnerKey = x.OwnerKey
    JOIN sidata.Finding AS f ON f.CollectionId = @c AND f.FindingId = x.FindingId
{APPLY}
WHERE f.RaFindingKey IS NOT NULL AND sp.P > 1;
    INSERT #o
SELECT x.OwnerKey,
       CASE WHEN EXISTS (SELECT 1 FROM #hold AS h WHERE h.OwnerKey = x.OwnerKey) THEN N'hold'
            -- #1625 an asset key whose asset a RETIRED CI holds or held is that CI's: retired (its tasks close as asset retired, none opens)
            WHEN x.OwnerKey LIKE N'asset:%' THEN CASE WHEN ra.CiId IS NULL THEN N'active' ELSE N'retired' END
            WHEN c.CiId IS NULL THEN N'hold' WHEN LOWER(LTRIM(RTRIM(c.Lifecycle))) = N'retired' THEN N'retired'
            WHEN c.Lifecycle IS NULL OR LOWER(LTRIM(RTRIM(c.Lifecycle))) = N'active' THEN N'active' ELSE N'hold' END,
       c.CiId, c.Owner, c.Department, c.CmdbId
FROM (SELECT OwnerKey FROM #f UNION SELECT r.OwnerKey FROM sidata.RemediationTask AS r JOIN #wk AS wb ON wb.OwnerKey = r.OwnerKey WHERE r.CollectionId = @b) AS x
LEFT JOIN sidata.Ci AS c ON x.OwnerKey NOT LIKE N'asset:%' AND c.CiId = LEFT(x.OwnerKey, 64)
{RETIRED_ASSET_X};
    INSERT #p SELECT r.* FROM sidata.RemediationTask AS r JOIN #wk AS wp ON wp.OwnerKey = r.OwnerKey WHERE r.CollectionId = @b;
    SET @msF = @msF + DATEDIFF(millisecond, @tp, SYSUTCDATETIME()); SET @tp = SYSUTCDATETIME();
INSERT #l
SELECT f.OwnerKey, s.TaskKey, s.TaskName, s.Kind, s.Product, s.Vendor, s.Version, NULL, pp.PlainPaths, NULL, f.FindingKey, f.FindingId, NULL
FROM #f AS f
JOIN #o AS o ON o.OwnerKey = f.OwnerKey AND o.Lc = N'active'
JOIN sidata.RemediationTaskSig AS s ON s.BuildId = @bid AND s.SigHash = f.SigHash
OUTER APPLY (SELECT TOP (1) x.KeepPlain FROM sidata.RemediationTaskSplit AS x
             WHERE s.Kind = N'software-upgrade' AND x.BuildId = @bid AND x.ComboHash = {COMBO_F}
             ORDER BY x.KeepPlain DESC) AS kp
-- the product's own task: the paths of the copies that are not bundled (or whose application cannot be named), in full
OUTER APPLY (SELECT MAX(x.PlainPaths) AS PlainPaths FROM sidata.RemediationTaskSplit AS x
             WHERE s.Kind = N'software-upgrade' AND x.BuildId = @bid AND x.ComboHash = {COMBO_F} AND x.TaskKey IS NULL) AS pp
OUTER APPLY (SELECT MAX(CASE WHEN x.TaskKey IS NULL AND ISNULL(x.Paths, N'') <> N'' THEN 1 ELSE 0 END) AS HasDisk FROM sidata.RemediationTaskSplit AS x
             WHERE s.Kind = N'software-upgrade' AND x.BuildId = @bid AND x.ComboHash = {COMBO_F}) AS dk
WHERE f.Exempt = 0 AND (kp.KeepPlain IS NULL OR kp.KeepPlain = 1)
  AND NOT (s.Kind = N'software-upgrade' AND ISNULL(dk.HasDisk, 0) = 0
           AND EXISTS (SELECT 1 FROM #p AS hb WHERE hb.OwnerKey = f.OwnerKey AND hb.Kind = N'bundled-upgrade' AND hb.State = N'open'
                                                AND ISNULL(hb.Product, N'') = s.Product AND ISNULL(hb.Version, N'') = s.Version))
  AND LOWER(LTRIM(RTRIM(s.TaskName))) <> LOWER(LTRIM(RTRIM(ISNULL(f.AssetName, N''))))
  AND LOWER(LTRIM(RTRIM(s.TaskName))) <> LOWER(LTRIM(RTRIM(ISNULL(f.CmdbName, N''))));
INSERT #l
SELECT f.OwnerKey, x.TaskKey, x.TaskName, N'bundled-upgrade', s.Product, s.Vendor, s.Version, x.Application, x.Paths, x.EvidenceAt, f.FindingKey, f.FindingId, x.ApplicationVersion
FROM #f AS f
JOIN #o AS o ON o.OwnerKey = f.OwnerKey AND o.Lc = N'active'
JOIN sidata.RemediationTaskSig AS s ON s.BuildId = @bid AND s.SigHash = f.SigHash AND s.Kind = N'software-upgrade'
JOIN sidata.RemediationTaskSplit AS x ON x.BuildId = @bid AND x.ComboHash = {COMBO_F} AND x.TaskKey IS NOT NULL
WHERE f.Exempt = 0 AND LOWER(LTRIM(RTRIM(x.TaskName))) <> LOWER(LTRIM(RTRIM(ISNULL(f.AssetName, N''))))
  AND LOWER(LTRIM(RTRIM(x.TaskName))) <> LOWER(LTRIM(RTRIM(ISNULL(f.CmdbName, N''))));
    SET @msU = @msU + DATEDIFF(millisecond, @tp, SYSUTCDATETIME()); SET @tp = SYSUTCDATETIME();
INSERT #t
SELECT HASHBYTES('SHA2_256', CONCAT(g.OwnerKey, N'|', g.TaskKey)), g.OwnerKey, g.TaskKey, g.TaskName, g.Kind, NULLIF(g.Product, N''), NULLIF(g.Vendor, N''),
       NULLIF(g.Version, N''), g.Application, g.Paths, g.EvidenceAt, g.Findings, g.Cves, g.SevRank, g.MaxRisk, g.MaxWeighted, g.Tier,
       g.Doms, CASE WHEN g.Doms = 1 THEN g.Dom END, g.Depts, CASE WHEN g.Depts = 1 THEN g.Dept END, g.AssetKey, g.AssetName, g.RatingRank, g.AppVersion, g.ListsCut
FROM (SELECT l.OwnerKey, l.TaskKey, MAX(l.TaskName) AS TaskName, MAX(l.Kind) AS Kind, MAX(l.Product) AS Product, MAX(l.Vendor) AS Vendor,
             CASE WHEN MIN(l.Version) = MAX(l.Version) THEN MAX(l.Version) ELSE N'' END AS Version, MAX(l.Application) AS Application,
             MAX(l.Paths) AS Paths, MAX(l.EvidenceAt) AS EvidenceAt, COUNT(DISTINCT l.FindingKey) AS Findings, COUNT(DISTINCT f.Cve) AS Cves,
             MAX(f.SevRank) AS SevRank, MAX(f.RiskScore) AS MaxRisk, MAX(f.Weighted) AS MaxWeighted, MIN(f.Tier) AS Tier,
             COUNT(DISTINCT ISNULL(f.SecurityDomain, N'')) AS Doms, MAX(f.SecurityDomain) AS Dom,
             COUNT(DISTINCT ISNULL(f.DepartmentId, -1)) AS Depts, MAX(f.DepartmentId) AS Dept, MAX(f.AssetKey) AS AssetKey, MAX(f.AssetName) AS AssetName,
             MAX(f.RatingRank) AS RatingRank, MAX(l.AppVersion) AS AppVersion, CONVERT(bit, MAX(CONVERT(int, f.ListsCut))) AS ListsCut
      FROM #l AS l JOIN #f AS f ON f.FindingId = l.FindingId
      GROUP BY l.OwnerKey, l.TaskKey) AS g;
INSERT #k
SELECT t.TaskId, l.FindingKey, MAX(l.OwnerKey), MIN(l.FindingId), MAX(f.Cve), MAX(f.Title), MAX(f.SevRank), MAX(f.RiskScore), NULLIF(MAX(l.Version), N''),
       MAX(f.RiskRating), MAX(f.Category), MAX(f.Subcategory), MAX(f.SecurityDomain), MAX(f.Weighted), MIN(f.Tier)
FROM #l AS l JOIN #t AS t ON t.OwnerKey = l.OwnerKey AND t.TaskKey = l.TaskKey JOIN #f AS f ON f.FindingId = l.FindingId
GROUP BY t.TaskId, l.FindingKey;
    SET @msT = @msT + DATEDIFF(millisecond, @tp, SYSUTCDATETIME()); SET @tp = SYSUTCDATETIME();
INSERT #ls
SELECT p.TaskId,
       CASE WHEN fx.AnyRow = 1 AND fx.Live = 0 THEN N'exempted'
            WHEN fx.OwnLive = 1 THEN
                 -- #1403 a software task whose finding's lists are not complete this run is HELD (its product may only be missing
                 -- from the cut list): never closed as task changed
                 CASE WHEN p.Kind = N'software-upgrade' AND fx.Cut = 1 THEN N'held'
                      -- ... and so is one whose product is not in the list at all while nobody says that the list is whole (only the
                      -- word true says so; the product with another version is there: then the task did change)
                      WHEN p.Kind = N'software-upgrade'
                           AND NOT EXISTS (SELECT 1 FROM #f AS f3 JOIN sidata.RemediationTaskSig AS s3 ON s3.BuildId = @bid AND s3.SigHash = f3.SigHash
                                           WHERE f3.OwnerKey = p.OwnerKey AND f3.FindingKey = pl.FindingKey AND s3.Kind = N'software-upgrade' AND s3.Product = ISNULL(p.Product, N''))
                           AND NOT EXISTS (SELECT 1 FROM #f AS f4 JOIN sidata.Finding AS fd ON fd.CollectionId = @c AND fd.FindingId = f4.FindingId
                                           WHERE f4.OwnerKey = p.OwnerKey AND f4.FindingKey = pl.FindingKey AND LOWER(LTRIM(RTRIM(fd.AffectedSoftwareComplete))) = N'true') THEN N'held'
                      WHEN p.Kind <> N'bundled-upgrade' THEN N'changed'
                      WHEN ISNULL(p.Version, N'') = N'' OR ISNULL(p.ApplicationPaths, N'') = N'' THEN N'unknown'
                      WHEN ev.HasDisk = 1 AND pa.Held = 0 THEN N'fixed'
                      WHEN ev.HasDisk = 1 THEN N'changed'
                      WHEN ev.Found = 1 THEN N'unknown'
                      -- not read this run, and the finding still names that version: not known
                      WHEN EXISTS (SELECT 1 FROM #f AS f2 JOIN sidata.RemediationTaskSig AS s2 ON s2.BuildId = @bid AND s2.SigHash = f2.SigHash
                                   WHERE f2.OwnerKey = p.OwnerKey AND f2.FindingKey = pl.FindingKey AND s2.Kind = N'software-upgrade'
                                     AND s2.Product = ISNULL(p.Product, N'') AND s2.Version = p.Version) THEN N'unknown'
                      ELSE N'changed' END
            -- #1364 the finding is now evidence on another finding of this CI (a meaning rule folded it): its task is not its own any more
            WHEN fx.AnyRow IS NULL AND EXISTS (SELECT 1 FROM sidata.FindingEvidence AS fz WHERE fz.CollectionId = @c AND fz.OwnKey = p.OwnerKey + N'|' + LOWER(pl.FindingKey)) THEN N'changed'
            WHEN fx.AnyRow = 1 THEN N'unknown'
            WHEN st.State = N'closed' AND st.CloseReason = N'remediated' THEN N'fixed'
            WHEN st.State = N'closed' AND st.CloseReason = N'asset_retired' THEN N'retired'
            WHEN st.State = N'closed' AND st.CloseReason = N'report changed' THEN N'report'
            WHEN st.State = N'closed' AND st.CloseReason = N'rekeyed' THEN N'changed'
            WHEN st.State = N'closed' AND st.CloseReason LIKE N'left out by%' THEN N'leftout'
            ELSE N'unknown' END
FROM #p AS p
JOIN #o AS o ON o.OwnerKey = p.OwnerKey AND o.Lc = N'active'
JOIN sidata.RemediationTaskFinding AS pl ON pl.CollectionId = @b AND pl.TaskId = p.TaskId
LEFT JOIN sidata.CiFindingState AS st ON st.OwnerKey = p.OwnerKey AND st.FindingKey = pl.FindingKey
OUTER APPLY (SELECT MAX(1) AS AnyRow, MAX(CASE WHEN f.Exempt = 0 THEN 1 ELSE 0 END) AS Live, MAX(CASE WHEN f.Own = 1 AND f.Exempt = 0 THEN 1 ELSE 0 END) AS OwnLive,
                    MAX(CONVERT(int, f.ListsCut)) AS Cut
             FROM #f AS f WHERE f.OwnerKey = p.OwnerKey AND f.FindingKey = pl.FindingKey) AS fx
-- the copy's evidence this run (bundled): read at all (Found), read with its paths on disk (HasDisk)
OUTER APPLY (SELECT MAX(1) AS Found, MAX(CASE WHEN ISNULL(x.Paths, N'') <> N'' THEN 1 ELSE 0 END) AS HasDisk FROM sidata.RemediationTaskSplit AS x
             WHERE p.Kind = N'bundled-upgrade' AND x.BuildId = @bid AND x.ComboHash = {COMBO_P} AND x.TaskKey IS NULL) AS ev
-- the task's own paths against them: one still holds it (Held) -- both sides the full paths as the evidence gives them
OUTER APPLY (SELECT MAX(z.Held) AS Held
             FROM (SELECT CASE WHEN EXISTS (SELECT 1 FROM sidata.RemediationTaskSplit AS x WHERE x.BuildId = @bid AND x.ComboHash = {COMBO_P} AND x.TaskKey IS NULL
                                                  AND CHARINDEX(N';' + LTRIM(RTRIM(s.[value])) + N';', N';' + ISNULL(x.Paths, N'') + N';') > 0) THEN 1 ELSE 0 END AS Held
                   FROM STRING_SPLIT(CASE WHEN p.Kind = N'bundled-upgrade' THEN ISNULL(p.ApplicationPaths, N'') ELSE N'' END, N';') AS s
                   WHERE LTRIM(RTRIM(s.[value])) <> N'') AS z) AS pa
WHERE p.State = N'open' AND NOT EXISTS (SELECT 1 FROM #t AS t WHERE t.TaskId = p.TaskId);
INSERT #d SELECT TaskId, SUM(CASE WHEN St IN (N'unknown', N'held') THEN 1 ELSE 0 END), SUM(CASE WHEN St = N'fixed' THEN 1 ELSE 0 END),
                 SUM(CASE WHEN St = N'retired' THEN 1 ELSE 0 END), SUM(CASE WHEN St = N'report' THEN 1 ELSE 0 END), SUM(CASE WHEN St = N'exempted' THEN 1 ELSE 0 END),
                 SUM(CASE WHEN St = N'leftout' THEN 1 ELSE 0 END), COUNT(*),
                 SUM(CASE WHEN St = N'held' THEN 1 ELSE 0 END)
FROM #ls GROUP BY TaskId;
    SET @nHeldLists = @nHeldLists + (SELECT COUNT(*) FROM #d AS dh JOIN #p AS ph ON ph.TaskId = dh.TaskId WHERE dh.HeldLists > 0 AND ph.State = N'open');
    SET @msB = @msB + DATEDIFF(millisecond, @tp, SYSUTCDATETIME()); SET @tp = SYSUTCDATETIME();
INSERT #out (Src, CollectionId, TaskId, OwnerKey, CiId, AssetKey, AssetName, TaskKey, TaskName, Kind, Product, Vendor, Version, Application, ApplicationPaths, EvidenceAt,
             Findings, Cves, HighestSeverity, MaxRiskScore, MaxWeightedRisk, Tier, SecurityDomain, DepartmentId, Departments, CiOwner, CiDepartment, CmdbId,
             FirstSeen, LastSeen, State, ClosedAt, ClosedWhy, ReopenCount, InThisCollection, RowHash, ChangedAt, SentInScope, HighestRiskRating, ApplicationVersion,
             SoftwareListsComplete)
SELECT CASE WHEN p.TaskId IS NULL THEN N'new' WHEN p.State = N'closed' THEN N'reopened' ELSE N'seen' END,
       @c, t.TaskId, t.OwnerKey, o.CiId, t.AssetKey, t.AssetName, t.TaskKey, t.TaskName, t.Kind, t.Product, t.Vendor, t.Version, t.Application, t.Paths, t.EvidenceAt,
       t.Findings, t.Cves, CASE t.SevRank WHEN 4 THEN N'critical' WHEN 3 THEN N'high' WHEN 2 THEN N'medium' WHEN 1 THEN N'low' ELSE N'info' END,
       t.MaxRisk, t.MaxWeighted, t.Tier, t.Dom, ad.DepartmentId, CASE WHEN ad.DepartmentId IS NULL THEN 0 ELSE 1 END, o.CiOwner, o.CiDept, o.CmdbId,
       ISNULL(p.FirstSeen, @ct), @ct, N'open', NULL, NULL, ISNULL(p.ReopenCount, 0) + CASE WHEN p.State = N'closed' THEN 1 ELSE 0 END, 1, 0x00, @now, p.SentInScope,
       {RATINGTEXT_T}, t.AppVersion,
       CASE WHEN t.Kind IN (N'software-upgrade', N'bundled-upgrade') THEN CASE WHEN t.ListsCut = 1 THEN N'no' ELSE N'yes' END END
FROM #t AS t
JOIN #o AS o ON o.OwnerKey = t.OwnerKey
LEFT JOIN #p AS p ON p.TaskId = t.TaskId
-- a task belongs to ONE CI: the CI's own department (sidata.Asset.DepartmentId -- the department its views scope by)
LEFT JOIN sidata.Asset AS ad ON ad.AssetKey = t.AssetKey;
INSERT #out (Src, CollectionId, TaskId, OwnerKey, CiId, AssetKey, AssetName, TaskKey, TaskName, Kind, Product, Vendor, Version, Application, ApplicationPaths, EvidenceAt,
             Findings, Cves, HighestSeverity, MaxRiskScore, MaxWeightedRisk, Tier, SecurityDomain, DepartmentId, Departments, CiOwner, CiDepartment, CmdbId,
             FirstSeen, LastSeen, State, ClosedAt, ClosedWhy, ReopenCount, InThisCollection, RowHash, ChangedAt, SentInScope, HighestRiskRating, ApplicationVersion,
             SoftwareListsComplete, LeftOutBy)
SELECT z.Src, @c, p.TaskId, p.OwnerKey, p.CiId, p.AssetKey, p.AssetName, p.TaskKey, p.TaskName, p.Kind, p.Product, p.Vendor, p.Version, p.Application, p.ApplicationPaths, p.EvidenceAt,
       p.Findings, p.Cves, p.HighestSeverity, p.MaxRiskScore, p.MaxWeightedRisk, p.Tier, p.SecurityDomain, p.DepartmentId, p.Departments, p.CiOwner, p.CiDepartment, p.CmdbId,
       p.FirstSeen, p.LastSeen, CASE WHEN z.Why IS NULL THEN p.State ELSE N'closed' END, CASE WHEN z.Why IS NULL THEN p.ClosedAt ELSE @ct END,
       ISNULL(z.Why, p.ClosedWhy), p.ReopenCount, 0, p.RowHash, p.ChangedAt, p.SentInScope, p.HighestRiskRating, p.ApplicationVersion,
       -- #1403 a task HELD because its finding's lists are not complete says so this run (never the base's old 'yes')
       CASE WHEN d.HeldLists > 0 THEN N'no' ELSE p.SoftwareListsComplete END,
       CASE WHEN z.Why = N'left out' THEN (SELECT MIN(ISNULL(sl.LeftOutBy, sl.CloseReason)) FROM sidata.RemediationTaskFinding AS ll
                                           JOIN sidata.CiFindingState AS sl ON sl.OwnerKey = p.OwnerKey AND sl.FindingKey = ll.FindingKey
                                           WHERE ll.CollectionId = @b AND ll.TaskId = p.TaskId AND sl.State = N'closed' AND sl.CloseReason LIKE N'left out by%')
            WHEN z.Why IS NULL AND p.State = N'closed' THEN p.LeftOutBy END
FROM #p AS p
LEFT JOIN #o AS o ON o.OwnerKey = p.OwnerKey
LEFT JOIN #d AS d ON d.TaskId = p.TaskId
CROSS APPLY (SELECT CASE WHEN p.State = N'closed' THEN N'carried-closed'
                         WHEN o.Lc = N'retired' THEN N'closed'
                         WHEN o.Lc = N'active' AND d.TaskId IS NOT NULL AND d.Unknown = 0 AND d.N > 0 THEN N'closed'
                         ELSE N'kept' END AS Src,
                    CASE WHEN p.State = N'closed' THEN NULL
                         WHEN o.Lc = N'retired' THEN N'asset retired'
                         WHEN o.Lc = N'active' AND d.TaskId IS NOT NULL AND d.Unknown = 0 AND d.N > 0 THEN
                              CASE WHEN d.Fixed = d.N THEN N'fixed' WHEN d.Fixed + d.Exempted = d.N THEN N'exempted' WHEN d.LeftOut > 0 THEN N'left out' WHEN d.Retired > 0 THEN N'asset retired' WHEN d.Report > 0 THEN N'report changed' ELSE N'task changed' END
                         END AS Why) AS z
WHERE NOT EXISTS (SELECT 1 FROM #t AS t WHERE t.TaskId = p.TaskId)
  AND (p.State = N'open' OR p.ClosedAt >= DATEADD(day, -@keep, @ct));
{CONTEXT}
UPDATE o SET RowHash = HASHBYTES('SHA2_256', {HASHCOLS}) FROM #out AS o;
-- #1367 an OPEN task whose context changed is changed too (the SQL hand-off's delta reads ChangedAt); the first fill of a context
-- (a task built before it existed) never is, and the context is never part of the row hash
UPDATE o SET ChangedAt = CASE WHEN p.TaskId IS NOT NULL AND p.RowHash = o.RowHash
                                   AND (p.ContextHash IS NULL OR o.ContextHash IS NULL OR p.ContextHash = o.ContextHash OR o.State <> N'open') THEN p.ChangedAt ELSE @now END
FROM #out AS o LEFT JOIN #p AS p ON p.TaskId = o.TaskId;
-- the same collection built once more: what is as this collection already had it keeps its time, so nothing is sent a second time. Only when
-- that build was finished (marked): one that stopped part-way was never read by anybody
IF @wasBuilt = 1
    UPDATE o SET ChangedAt = n.ChangedAt
    FROM #out AS o JOIN sidata.RemediationTask AS n ON n.CollectionId = @c AND n.OwnerKey = o.OwnerKey AND n.TaskId = o.TaskId
    WHERE o.ChangedAt = @now AND n.RowHash = o.RowHash
      AND (n.ContextHash = o.ContextHash OR (n.ContextHash IS NULL AND o.ContextHash IS NULL) OR o.State <> N'open');
    SET @noTask = @noTask + (SELECT COUNT(*) FROM (SELECT DISTINCT f.OwnerKey, f.FindingKey FROM #f AS f JOIN #o AS o ON o.OwnerKey = f.OwnerKey AND o.Lc = N'active'
                                                   WHERE f.Exempt = 0 AND NOT EXISTS (SELECT 1 FROM #l AS l WHERE l.OwnerKey = f.OwnerKey AND l.FindingKey = f.FindingKey)) AS q);
    SELECT @nTasks = @nTasks + COUNT(*), @nOpen = @nOpen + SUM(CASE WHEN State = N'open' THEN 1 ELSE 0 END), @nClosed = @nClosed + SUM(CASE WHEN State = N'closed' THEN 1 ELSE 0 END),
           @nNewlyClosed = @nNewlyClosed + SUM(CASE WHEN Src = N'closed' THEN 1 ELSE 0 END), @nKept = @nKept + SUM(CASE WHEN Src = N'kept' THEN 1 ELSE 0 END),
           @nReopened = @nReopened + SUM(CASE WHEN Src = N'reopened' THEN 1 ELSE 0 END)
    FROM #out HAVING COUNT(*) > 0;
    SET @nFindings = @nFindings + (SELECT COUNT(*) FROM (SELECT DISTINCT OwnerKey, FindingKey FROM #f) AS q);
    SET @nOwn = @nOwn + (SELECT COUNT(*) FROM #f WHERE Own = 1);
    IF EXISTS (SELECT 1 FROM #ls) SET @states = CONCAT(@states + N',', (SELECT STRING_AGG(CONVERT(nvarchar(max), St), N',') FROM #ls));
    INSERT #tr (Channel, Opened, ClosedFixed, ClosedOther)
    SELECT {CHANNEL_O}, SUM(CASE WHEN o.Src IN (N'new', N'reopened') THEN 1 ELSE 0 END),
           SUM(CASE WHEN o.Src = N'closed' AND o.ClosedWhy = N'fixed' THEN 1 ELSE 0 END),
           SUM(CASE WHEN o.Src = N'closed' AND ISNULL(o.ClosedWhy, N'') <> N'fixed' THEN 1 ELSE 0 END)
    FROM #out AS o GROUP BY {CHANNEL_O};
    SET @msO = @msO + DATEDIFF(millisecond, @tp, SYSUTCDATETIME()); SET @tp = SYSUTCDATETIME();
{CH_PRE}
    BEGIN TRAN;
    DELETE l FROM sidata.RemediationTaskFinding AS l JOIN #wk AS w ON w.OwnerKey = l.OwnerKey WHERE l.CollectionId = @c;
    DELETE t FROM sidata.RemediationTask AS t JOIN #wk AS w ON w.OwnerKey = t.OwnerKey WHERE t.CollectionId = @c;
{CH_DEL}
    INSERT sidata.RemediationTask (CollectionId, TaskId, OwnerKey, CiId, AssetKey, AssetName, TaskKey, TaskName, Kind, Product, Vendor, Version, Application, ApplicationPaths,
                                   EvidenceAt, Findings, Cves, HighestSeverity, MaxRiskScore, MaxWeightedRisk, Tier, SecurityDomain, DepartmentId, Departments, CiOwner,
                                   CiDepartment, CmdbId, FirstSeen, LastSeen, State, ClosedAt, ClosedWhy, ReopenCount, InThisCollection, RowHash, ChangedAt, SentInScope,
                                   TaskKeyHash, Channel, HighestRiskRating, ApplicationVersion,
                                   WhatToDo, RecommendedUpdate, RemediationSteps, CveList, ExploitAvailable, EndOfSupport, EndOfSupportDate, DueDate, FirstDetected,
                                   WithinAcceptedLifecycle, DetectedPaths, AssetType, AssetOs, AssetIp, AssetEnvironment, InternetExposed, AlsoReportedBy, ContextHash,
                                   SoftwareListsComplete, LeftOutBy)
    SELECT o.CollectionId, o.TaskId, o.OwnerKey, o.CiId, o.AssetKey, o.AssetName, o.TaskKey, o.TaskName, o.Kind, o.Product, o.Vendor, o.Version, o.Application, o.ApplicationPaths,
           o.EvidenceAt, o.Findings, o.Cves, o.HighestSeverity, o.MaxRiskScore, o.MaxWeightedRisk, o.Tier, o.SecurityDomain, o.DepartmentId, o.Departments, o.CiOwner,
           o.CiDepartment, o.CmdbId, o.FirstSeen, o.LastSeen, o.State, o.ClosedAt, o.ClosedWhy, o.ReopenCount, o.InThisCollection, o.RowHash, o.ChangedAt, o.SentInScope,
           HASHBYTES('SHA2_256', o.TaskKey), {CHANNEL_O}, o.HighestRiskRating, o.ApplicationVersion,
           o.WhatToDo, o.RecommendedUpdate, o.RemediationSteps, o.CveList, o.ExploitAvailable, o.EndOfSupport, o.EndOfSupportDate, o.DueDate, o.FirstDetected,
           o.WithinAcceptedLifecycle, o.DetectedPaths, o.AssetType, o.AssetOs, o.AssetIp, o.AssetEnvironment, o.InternetExposed, o.AlsoReportedBy, o.ContextHash,
           o.SoftwareListsComplete, o.LeftOutBy
    FROM #out AS o JOIN #wk AS w ON w.OwnerKey = o.OwnerKey;
    INSERT sidata.RemediationTaskFinding (CollectionId, TaskId, FindingKey, OwnerKey, FindingId, Cve, Title, Severity, RiskScore, Version, InThisCollection, SentInScope,
                                          RiskRating, Category, Subcategory, SecurityDomain, WeightedRisk, Tier)
    SELECT @c, k.TaskId, k.FindingKey, k.OwnerKey, k.FindingId, k.Cve, k.Title,
           CASE k.SevRank WHEN 4 THEN N'critical' WHEN 3 THEN N'high' WHEN 2 THEN N'medium' WHEN 1 THEN N'low' ELSE N'info' END, k.RiskScore, k.Version, 1, bl.SentInScope,
           k.RiskRating, k.Category, k.Subcategory, k.SecurityDomain, k.Weighted, k.Tier
    FROM #k AS k JOIN #out AS o ON o.TaskId = k.TaskId JOIN #wk AS w ON w.OwnerKey = o.OwnerKey
    LEFT JOIN sidata.RemediationTaskFinding AS bl ON bl.CollectionId = @b AND bl.TaskId = k.TaskId AND bl.FindingKey = k.FindingKey;
    -- a carried link keeps its finding-level values; a link written before they existed takes them from its finding in the base
    INSERT sidata.RemediationTaskFinding (CollectionId, TaskId, FindingKey, OwnerKey, FindingId, Cve, Title, Severity, RiskScore, Version, InThisCollection, SentInScope,
                                          RiskRating, Category, Subcategory, SecurityDomain, WeightedRisk, Tier)
    SELECT @c, pl.TaskId, pl.FindingKey, pl.OwnerKey, NULL, pl.Cve, pl.Title, pl.Severity, pl.RiskScore, pl.Version, 0, pl.SentInScope,
           COALESCE(pl.RiskRating, bf.RiskRating), COALESCE(pl.Category, bf.Category), COALESCE(pl.Subcategory, bf.Subcategory), COALESCE(pl.SecurityDomain, bf.SecurityDomain),
           COALESCE(pl.WeightedRisk, bf.RiskScoreWeighted, bf.RiskScore), COALESCE(pl.Tier, bf.Tier)
    FROM sidata.RemediationTaskFinding AS pl
    JOIN #out AS o ON o.TaskId = pl.TaskId AND o.InThisCollection = 0
    JOIN #wk AS w ON w.OwnerKey = o.OwnerKey
    LEFT JOIN sidata.Finding AS bf ON bf.CollectionId = @b AND bf.FindingId = pl.FindingId
    WHERE pl.CollectionId = @b;
{CH_INS}
    -- a carried task written before the risk rating was kept: its highest one from its links (as a built task's)
    UPDATE t SET HighestRiskRating = x.Rating
    FROM sidata.RemediationTask AS t
    JOIN {CH_WKWC} AS w ON w.OwnerKey = t.OwnerKey
    CROSS APPLY (SELECT {RATINGTEXT_X} AS Rating
                 FROM (SELECT MAX({RATINGRANK_L}) AS Rk FROM sidata.RemediationTaskFinding AS l WHERE l.CollectionId = t.CollectionId AND l.TaskId = t.TaskId) AS q) AS x
    WHERE t.CollectionId = @c AND t.HighestRiskRating IS NULL AND t.InThisCollection = 0 AND x.Rating IS NOT NULL;
    COMMIT;
{CH_POST}
    SET @msW = @msW + DATEDIFF(millisecond, @tp, SYSUTCDATETIME());
    SET @ranges = @ranges + 1;
    IF @take > @maxTake SET @maxTake = @take;
    SET @lo = @lo + @take;
    -- the range is sized by its WRITE (the transaction: about two seconds, as before) -- the working out before it holds no lock,
    -- and a larger range spreads what every range costs anyway over more CIs
    SET @ms = DATEDIFF(millisecond, @tp, SYSUTCDATETIME());
    SET @take = CASE WHEN @ms < 1000 AND @take < @wn THEN @take * 2 WHEN @ms > 4000 AND @take > 1 THEN @take / 2 ELSE @take END;
END
{CH_END}
IF APPLOCK_TEST(N'public', N'si-remediation-task-build', N'Exclusive', N'Session') = 1 THROW 51277, N'the build lock was lost before the collection was marked -- the next run writes it again', 1;
-- #1283 the task reports' stored rows, from the collection's final task rows -- written BEFORE the mark, so a collection the
-- task grids show always has them
SET @tp = SYSUTCDATETIME();
{ROLLUP}
SET @ph = @ph + CONCAT(N'reports=', DATEDIFF(millisecond, @tp, SYSUTCDATETIME()), N';');
UPDATE sidata.Collection SET RemediationTasksAt = SYSUTCDATETIME(), RemediationTaskRollupAt = SYSUTCDATETIME(), RemediationTaskMinAssets = @mass WHERE CollectionId = @c;
SET @ph = @ph + CONCAT(N'findings=', @msF, N';owners+units=', @msU, N';tasks+links=', @msT, N';base-states=', @msB, N';out+hash=', @msO, N';write=', @msW, N';ranges=', @ranges, N';largest-range=', @maxTake, N';');
SELECT @nTasks AS Tasks, @nOpen AS [Open], @nClosed AS Closed, @nNewlyClosed AS NewlyClosed, @nKept AS Kept, @nReopened AS Reopened,
       (SELECT COUNT(*) FROM sidata.RemediationTaskFinding WHERE CollectionId = @c) AS Links, @nFindings AS Findings, @noTask AS NoTask,
       @nOwn AS OwnRows, (SELECT COUNT(*) FROM #rep) AS CompleteReports, @states AS LinkStates, @ranges AS WriteRanges, (SELECT COUNT(*) FROM #hold) AS Held, @ph AS BuildPhases, @nHeldLists AS HeldLists{CH_SEL};
'@
    # #1484 the build from changes (SI_Data_OneModel on): carried CIs copied, the rest built as before; off = none of it (every
    # part below is empty and the statement is the full build, as before)
    $chp = Get-SIRemediationTaskChangeParts -On:$Changes
    foreach ($ck in @($chp.Keys)) { $text = $text.Replace('{' + $ck + '}', [string]$chp[$ck]) }
    $rkF = Get-SIRemediationTaskRatingRankSql -Column 'f.RiskRating'
    $text = $text.Replace('{ROLLUP}', (Get-SIRemediationTaskReportsSql)).Replace('{CONTEXT}', (Get-SIRemediationTaskContextSql))
    $text = $text.Replace('{RATINGRANK_F}', $rkF).Replace('{RATINGTEXT_F}', (Get-SIRemediationTaskRatingTextSql -Rank $rkF))
    $text = $text.Replace('{RATINGTEXT_T}', (Get-SIRemediationTaskRatingTextSql -Rank 't.RatingRank')).Replace('{RATINGTEXT_X}', (Get-SIRemediationTaskRatingTextSql -Rank 'q.Rk'))
    $text = $text.Replace('{RATINGRANK_L}', (Get-SIRemediationTaskRatingRankSql -Column 'l.RiskRating')).Replace('{CHANNEL_O}', (Get-SIRemediationTaskChannelSql -Kind 'o.Kind'))
    $text = $text.Replace('{SIG}', $sig).Replace('{APPLY}', (Get-SIRemediationTaskKeyApplySql)).Replace('{HASHCOLS}', $hashCols)
    # #1403 a finding's lists are NOT complete: the report says so (si_affected_software_complete false), or its product list fills its
    # column and NO document could be read to read it in full -- never merely because the list is long
    $text = $text.Replace('{LISTSCUT_F}', (Get-SIRemediationTaskListsCutSql))
    # #1625 the retired CI behind an asset key (the finding lifecycle reads the same resolution)
    $text = $text.Replace('{RETIRED_ASSET_X}', (Get-SIDataRetiredAssetApplySql -Owner 'x.OwnerKey' -Alias 'ra').Trim())
    $text = $text.Replace('{COMBO_F}', (& $combo 'f.OwnerKey' 's.Vendor' 's.Product' 's.Version'))
    $text.Replace('{COMBO_P}', (& $combo 'p.OwnerKey' 'p.Vendor' "ISNULL(p.Product, N'')" 'p.Version'))
}

function Get-SIRemediationTaskKeptIdsSql {
    <# #1884: the tasks of a collection kept open while their findings are not known -- id and CI, @Take rows at most. The build's own count
       has just read the same rows, so this reads memory. Ids only: no name, no text. #>
    'SET NOCOUNT ON; SELECT TOP (CONVERT(int, @Take)) CONVERT(varchar(64), t.TaskId, 2) AS TaskId, t.CiId FROM sidata.RemediationTask AS t WHERE t.CollectionId = CONVERT(int, @CollectionId) AND t.State = N''open'' AND t.InThisCollection = 0 ORDER BY t.TaskId;'
}

function Write-SIRemediationTaskKeptIds {
    <# #1884: the ids of the kept tasks on log lines of 10, -Most at most ('and N more'). A read that fails is said and never fails the build. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)]$CollectionId, [long]$Kept = 0, [int]$Most = 200, [Parameter(Mandatory)][scriptblock]$Log)
    try {
        $kiClock = [Diagnostics.Stopwatch]::StartNew()
        $kiRows = & $Invoke (Get-SIRemediationTaskKeptIdsSql) @{ CollectionId = [string]$CollectionId; Take = [string]$Most } 'reader'
        $kiIds = @(@($kiRows) | ForEach-Object { $_ } | Where-Object { $null -ne $_ } | ForEach-Object { $kiCi = $_['CiId']; '{0} (CI {1})' -f [string]$_['TaskId'], $(if ($null -eq $kiCi -or $kiCi -is [System.DBNull] -or -not "$kiCi") { 'none' } else { [string]$kiCi }) })
        for ($kiI = 0; $kiI -lt $kiIds.Count; $kiI += 10) { & $Log 'INFO' ('remediation tasks: kept as they were: ' + (@($kiIds[$kiI..([Math]::Min($kiI + 9, $kiIds.Count - 1))]) -join '; ')) }
        & $Log 'INFO' ('remediation tasks: {0} of {1} kept task id(s) listed{2} ({3:N1} s)' -f $kiIds.Count, $Kept, $(if ($Kept -gt $kiIds.Count) { ', {0} more not listed' -f ($Kept - $kiIds.Count) } else { '' }), $kiClock.Elapsed.TotalSeconds)
    } catch { & $Log 'WARN' ('remediation tasks: the ids of the {0} kept task(s) could not be read ({1}) -- the tasks themselves are built' -f $Kept, $_.Exception.Message) }
}

function Get-SIRemediationTaskSchemaCheckSql {
    <# 1 when the database carries what the tasks are built from and written to; else 0. #>
    $need = @(
        "OBJECT_ID('sidata.RemediationTask')", "OBJECT_ID('sidata.RemediationTaskFinding')", "OBJECT_ID('sidata.RemediationTaskSig')", "OBJECT_ID('sidata.RemediationTaskSplit')",
        "OBJECT_ID('sidata.CiFindingState')", "OBJECT_ID('sidata.CiBuildState')", "OBJECT_ID('sidata.Ci')", "OBJECT_ID('sidata.CiLink')",
        "COL_LENGTH('sidata.Collection', 'RemediationTasksAt')", "COL_LENGTH('sidata.Collection', 'ContextAt')", "COL_LENGTH('sidata.Collection', 'RetiredAt')",
        "COL_LENGTH('sidata.Collection', 'RaPartialReason')", "COL_LENGTH('sidata.Collection', 'RaPartialScope')",
        "COL_LENGTH('sidata.Finding', 'RaFindingKey')", "OBJECT_ID('sidata.FindingEvidence')", "COL_LENGTH('sidata.Finding', 'CarriedFrom')", "COL_LENGTH('sidata.Finding', 'Component')",
        "COL_LENGTH('sidata.Finding', 'Category')", "COL_LENGTH('sidata.Finding', 'Subcategory')", "COL_LENGTH('sidata.Finding', 'AffectedVersion')",
        "COL_LENGTH('sidata.Finding', 'AffectedProduct')", "COL_LENGTH('sidata.Finding', 'AffectedVendor')", "COL_LENGTH('sidata.Finding', 'AffectedSoftware')", "COL_LENGTH('sidata.Finding', 'FixRecommendedUpdate')",
        "COL_LENGTH('sidata.Finding', 'FixRecommendedUpdateId')", "COL_LENGTH('sidata.Finding', 'DepartmentId')", "COL_LENGTH('sidata.Finding', 'RiskScoreWeighted')",
        "COL_LENGTH('sidata.Finding', 'CmdbName')", "COL_LENGTH('sidata.Finding', 'ContextCmdbName')", "COL_LENGTH('sidata.Ci', 'Owner')", "COL_LENGTH('sidata.Ci', 'Department')", "COL_LENGTH('sidata.Asset', 'DepartmentId')", "COL_LENGTH('sidata.Finding', 'ExemptionId')",
        "COL_LENGTH('sidata.RemediationTask', 'SentInScope')", "COL_LENGTH('sidata.RemediationTaskFinding', 'SentInScope')",
        "COL_LENGTH('sidata.RemediationTaskSig', 'CreatedAt')", "COL_LENGTH('sidata.RemediationTaskSplit', 'CreatedAt')",
        # #1283 the task reports' columns and tables (the schema step adds them; a build never writes half of them)
        "COL_LENGTH('sidata.RemediationTask', 'TaskKeyHash')", "COL_LENGTH('sidata.RemediationTask', 'Channel')", "COL_LENGTH('sidata.RemediationTask', 'HighestRiskRating')",
        "COL_LENGTH('sidata.RemediationTaskFinding', 'Category')", "COL_LENGTH('sidata.RemediationTaskFinding', 'Subcategory')", "COL_LENGTH('sidata.RemediationTaskFinding', 'RiskRating')",
        "COL_LENGTH('sidata.RemediationTaskFinding', 'SecurityDomain')", "COL_LENGTH('sidata.RemediationTaskFinding', 'WeightedRisk')", "COL_LENGTH('sidata.RemediationTaskFinding', 'Tier')",
        "COL_LENGTH('sidata.Finding', 'RiskRating')", "COL_LENGTH('sidata.Collection', 'RemediationTaskRollupAt')", "COL_LENGTH('sidata.Collection', 'RemediationTaskMinAssets')",
        "OBJECT_ID('sidata.RemediationTaskRollup')", "OBJECT_ID('sidata.RemediationTaskTrend')",
        # #1367 the task's context for a ticket: its columns and what it is read from
        "COL_LENGTH('sidata.RemediationTask', 'ApplicationVersion')", "COL_LENGTH('sidata.RemediationTask', 'WhatToDo')", "COL_LENGTH('sidata.RemediationTask', 'DetectedPaths')",
        "COL_LENGTH('sidata.RemediationTask', 'AlsoReportedBy')", "COL_LENGTH('sidata.RemediationTask', 'ContextHash')",
        "COL_LENGTH('sidata.Finding', 'FixRemediationFull')", "COL_LENGTH('sidata.Finding', 'EosStatus')", "COL_LENGTH('sidata.Finding', 'FixDueDate')",
        "COL_LENGTH('sidata.Finding', 'SourceFirstDetected')", "COL_LENGTH('sidata.Finding', 'HasExploit')", "COL_LENGTH('sidata.Ci', 'IpAddress')", "COL_LENGTH('sidata.Ci', 'Environment')",
        "COL_LENGTH('sidata.Ci', 'CmdbEnvironment')", "COL_LENGTH('sidata.Ci', 'ServiceEnvironment')", "COL_LENGTH('sidata.Ci', 'OsName')",
        "OBJECT_ID('sidata.SoftwareEvidence')", "OBJECT_ID('sidata.KeyFigure')", "OBJECT_ID('sidata.FindingLifecycleRisk')",
        # #1388 the finding model's due date (the task's due date where the provider sets none)
        "COL_LENGTH('sidata.CiFindingState', 'DueAt')",
        # #1403 whether a finding's / a task's affected software lists are complete
        "COL_LENGTH('sidata.Finding', 'AffectedSoftwareComplete')", "COL_LENGTH('sidata.RemediationTask', 'SoftwareListsComplete')",
        # which list or rule leaves a finding out, on the finding and on its task
        "COL_LENGTH('sidata.CiFindingState', 'LeftOutBy')", "COL_LENGTH('sidata.RemediationTask', 'LeftOutBy')")
    'SELECT CASE WHEN ' + (($need | ForEach-Object { "$_ IS NOT NULL" }) -join ' AND ') + ' THEN 1 ELSE 0 END'
}

function Get-SIRemediationTaskPendingSql {
    <#
        The NEWEST complete Detailed collection (its context prepared -- the fix columns come from there) with: whether its tasks
        are built, its base (the newest collection built before it that still has its task rows), and the moment the finding
        lifecycle last processed (sidata.CiBuildState FindingStateSnapshot -- the tasks wait for it).
    #>
    @'
SELECT TOP (1) c.CollectionId, c.CollectionTime, c.RemediationTasksAt, c.ContextAt,
       (SELECT TOP (1) b.CollectionId FROM sidata.Collection AS b
        WHERE b.Kind = N'Detailed' AND b.RemediationTasksAt IS NOT NULL AND b.CollectionTime < c.CollectionTime
          AND EXISTS (SELECT 1 FROM sidata.RemediationTask AS t WHERE t.CollectionId = b.CollectionId)
        ORDER BY b.CollectionTime DESC) AS BaseId,
       (SELECT TOP (1) TRY_CONVERT(datetime2(3), s.Value, 127) FROM sidata.CiBuildState AS s WHERE s.Name = N'FindingStateSnapshot') AS StateAt
FROM sidata.Collection AS c
WHERE c.Kind = N'Detailed' AND c.Status = 'Complete' AND c.RetiredAt IS NULL AND c.ContextAt IS NOT NULL
ORDER BY c.CollectionTime DESC;
'@
}

function Get-SIRemediationTaskRetentionSql {
    <# One batch (@Take rows) of the task rows of collections OLDER than the base (@KeepFrom: the oldest collection kept);
       their mark is cleared once their rows are gone. Answers the rows removed. #>
    @'
SET NOCOUNT ON;
DECLARE @t DATETIME2(3) = (SELECT CollectionTime FROM sidata.Collection WHERE CollectionId = CONVERT(int, @KeepFrom));
DECLARE @n INT = 0;
IF @t IS NOT NULL
BEGIN
    -- #1283 the task reports' rows go with their tasks (the trend rows stay: they are the history)
    DELETE TOP (CONVERT(int, @Take)) r FROM sidata.RemediationTaskRollup AS r
    WHERE r.CollectionId IN (SELECT c.CollectionId FROM sidata.Collection AS c WHERE c.CollectionTime < @t);
    SET @n = @@ROWCOUNT;
    IF @n = 0
    BEGIN
        DELETE TOP (CONVERT(int, @Take)) l FROM sidata.RemediationTaskFinding AS l
        WHERE l.CollectionId IN (SELECT c.CollectionId FROM sidata.Collection AS c WHERE c.CollectionTime < @t);
        SET @n = @@ROWCOUNT;
    END
    IF @n = 0
    BEGIN
        DELETE TOP (CONVERT(int, @Take)) t FROM sidata.RemediationTask AS t
        WHERE t.CollectionId IN (SELECT c.CollectionId FROM sidata.Collection AS c WHERE c.CollectionTime < @t);
        SET @n = @@ROWCOUNT;
    END
    IF @n = 0
        UPDATE c SET RemediationTasksAt = NULL, RemediationTaskRollupAt = NULL FROM sidata.Collection AS c
        WHERE c.CollectionTime < @t AND c.RemediationTasksAt IS NOT NULL
          AND NOT EXISTS (SELECT 1 FROM sidata.RemediationTask AS t WHERE t.CollectionId = c.CollectionId);
END
SELECT @n;
'@
}

function Invoke-SIRemediationTaskRetentionIdle {
    <#
        3.1.68 part 2 (RUN-WEIGHT-1): THE IDLE MODE'S share of the task retention a run no longer does -- the task rows (and, where
        the database has them, the change inputs and the working rows a build left behind) of collections OLDER than the base of
        the newest collection whose tasks are built: the base is the newest collection before it that still has its task rows,
        exactly what the build itself named. The same two statements as the build (Get-SIRemediationTaskRetentionSql,
        Get-SIRemediationTaskChangeRetentionSql), batch after batch, -StopNow asked before every batch. No task build runs in idle
        time, so no build's working rows are kept. Never throws. Answers the rows removed.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [scriptblock]$StopNow, [scriptblock]$Log)
    $total = 0L
    try {
        if ([int](& $Invoke "SELECT CASE WHEN OBJECT_ID('sidata.RemediationTask') IS NOT NULL AND OBJECT_ID('sidata.RemediationTaskRollup') IS NOT NULL AND OBJECT_ID('sidata.RemediationTaskFinding') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RemediationTasksAt') IS NOT NULL AND COL_LENGTH('sidata.Collection', 'RemediationTaskRollupAt') IS NOT NULL THEN 1 ELSE 0 END" @{} 'scalar') -ne 1) { return 0L }
        $keepFrom = & $Invoke @'
SET NOCOUNT ON;
DECLARE @n INT = (SELECT TOP (1) c.CollectionId FROM sidata.Collection AS c WHERE c.Kind = N'Detailed' AND c.RemediationTasksAt IS NOT NULL AND EXISTS (SELECT 1 FROM sidata.RemediationTask AS t WHERE t.CollectionId = c.CollectionId) ORDER BY c.CollectionTime DESC);
DECLARE @b INT = (SELECT TOP (1) b.CollectionId FROM sidata.Collection AS b WHERE b.Kind = N'Detailed' AND b.RemediationTasksAt IS NOT NULL AND b.CollectionTime < (SELECT CollectionTime FROM sidata.Collection WHERE CollectionId = @n)
                    AND EXISTS (SELECT 1 FROM sidata.RemediationTask AS t WHERE t.CollectionId = b.CollectionId) ORDER BY b.CollectionTime DESC);
SELECT ISNULL(@b, @n);
'@ @{} 'scalar'
        if ($null -eq $keepFrom -or $keepFrom -is [System.DBNull]) { return 0L }
        $ask = { if (-not $StopNow) { return '' }; $w = ''; try { $w = [string](& $StopNow) } catch { $w = 'stop' }; $w }
        while (-not (& $ask)) {
            $n = [long](& $Invoke (Get-SIRemediationTaskRetentionSql) @{ KeepFrom = [string]$keepFrom; Take = '20000' } 'scalar')
            $total += $n
            if ($n -le 0) { break }
        }
        if (([int](& $Invoke (Get-SIRemediationTaskChangeSchemaSql) @{} 'scalar')) -eq 1) {
            $none = [guid]::NewGuid().ToString()
            while (-not (& $ask)) {
                $n = [long](& $Invoke (Get-SIRemediationTaskChangeRetentionSql) @{ KeepFrom = [string]$keepFrom; Take = '20000'; BuildId = $none } 'scalar')
                $total += $n
                if ($n -le 0) { break }
            }
        }
        if ($total -gt 0 -and $Log) { & $Log 'INFO' ('tasks       : {0:N0} task row(s) of older collections removed in idle time' -f $total) }
    } catch { if ($Log) { & $Log 'WARN' ('tasks       : the task rows of older collections were not all removed ({0}) -- the next idle pass goes on' -f $_.Exception.Message) } }
    $total
}

function ConvertTo-SIRemediationTaskHex {
    <# PURE. A binary value (byte[]) as upper-case hex; '' for none. #>
    param($Value)
    if ($null -eq $Value -or $Value -is [System.DBNull]) { return '' }
    $bytes = [byte[]]$Value
    [BitConverter]::ToString($bytes).Replace('-', '')
}

function Write-SIRemediationTaskStage {
    <# The working rows of one build, 1000 per statement. -Part sig | split. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$BuildId, [Parameter(Mandatory)][string]$Part,
          [AllowEmptyCollection()][System.Collections.Generic.List[object]]$Rows)
    if ($null -eq $Rows -or $Rows.Count -eq 0) { return 0 }
    $sql = Get-SIRemediationTaskStageSql -Part $Part
    for ($i = 0; $i -lt $Rows.Count; $i += 1000) {
        $chunk = $Rows.GetRange($i, [Math]::Min(1000, $Rows.Count - $i)).ToArray()   # (not $part: -Part is a [string] parameter of this function)
        $null = & $Invoke $sql @{ BuildId = $BuildId; rows = (ConvertTo-Json -InputObject @($chunk) -Compress -Depth 4) } 'nonquery'
    }
    $Rows.Count
}

function Invoke-SIRemediationTaskSignatures {
    <#
        The rule over every distinct signature of the collection: read (Get-SIRemediationTaskSigSql), worked out
        (ConvertTo-SIRemediationTaskUnits), written to the build's working rows. Returns @{ Signatures; Units; NoUnit }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)][string]$BuildId,
          [Parameter(Mandatory)][string[]]$Fields, [Parameter(Mandatory)]$Map, $Plan, $ValueMaps, [int]$FlushUnits = 5000,
          # #1484 only the signatures of the CIs this build works out
          [switch]$Changes)
    if ($null -eq $Plan) { $Plan = Get-SIFindingFieldPlan -Map $Map }
    # #1399 (owner 2026-11-26: "memory issues must not be a problem in any step"): the signatures are READ ROW BY ROW and their
    # units written every -FlushUnits -- never every signature of the collection held at once
    # RESUMABLE (#1399 review): the statement sorts by the hash (binary); what was written is never read again -- a read that
    # breaks on a temporary SQL error is read again from the signature after the last one written, the unwritten units dropped
    $st = @{ Out = (New-Object System.Collections.Generic.List[object]); Res = [pscustomobject]@{ Signatures = 0; Units = 0; NoUnit = 0 }
             P = @{ Sig = 0; NoUnit = 0; Last = $null }; Done = $null }
    $flushSig = {
        $st.Res.Units += Write-SIRemediationTaskStage -Invoke $Invoke -BuildId $BuildId -Part 'sig' -Rows $st.Out; $st.Out.Clear()
        $st.Res.Signatures += $st.P.Sig; $st.Res.NoUnit += $st.P.NoUnit; if ($null -ne $st.P.Last) { $st.Done = $st.P.Last }
        $st.P = @{ Sig = 0; NoUnit = 0; Last = $null }
    }
    $onRow = {
        param($r)
        if ($null -eq $r) { return }
        $hex = ([string]$r['SigHex']).ToUpperInvariant()
        if ($null -ne $st.Done -and [string]::CompareOrdinal($hex, $st.Done) -le 0) { return }
        $st.P.Sig++; $st.P.Last = $hex
        if ($hex -notmatch '^[0-9A-Fa-f]{64}$') { throw ('a finding signature came back without its hash ({0})' -f $hex) }
        $vals = [ordered]@{}
        for ($i = 0; $i -lt $Fields.Count; $i++) { $v = $r[('c{0}' -f $i)]; if ($v -is [System.DBNull]) { $v = $null }; $vals[$Fields[$i]] = $v }
        $units = ConvertTo-SIRemediationTaskUnits -Values $vals -Map $Map -Plan $Plan -ValueMaps $ValueMaps
        if (@($units).Count -eq 0) { $st.P.NoUnit++; return }
        $n = 0
        foreach ($u in @($units)) {
            $n++
            $st.Out.Add([ordered]@{ h = $hex; u = $n; k = $u.TaskKey; n = $u.TaskName; d = $u.Kind; p = $u.Product; v = $u.Vendor; r = $u.Version })
        }
        if ($st.Out.Count -ge $FlushUnits) { & $flushSig }
    }
    $null = Invoke-SIRemediationTaskRows -Invoke $Invoke -Sql (Get-SIRemediationTaskSigSql -Fields $Fields -Changes:$Changes) -Params @{ CollectionId = [string]$CollectionId; BuildId = $BuildId } -OnRow $onRow `
        -OnRetry { $st.Out.Clear(); $st.P = @{ Sig = 0; NoUnit = 0; Last = $null } }
    & $flushSig
    $st.Res
}

function Invoke-SIRemediationTaskRows {
    <#
        #1399 one read of ANY size, a row at a time: the data sync's streaming reader (Invoke-SIDataSqlStream -- mode 'stream' on a
        seam that reads row by row) when it is loaded, else the seam's 'reader' answer walked row by row. Returns the rows read.
    #>
    # -OnRetry { }: a TEMPORARY SQL error after rows were handed on (the seam cannot send the statement again by itself then) --
    # the caller drops what it has not written and the read starts again (its -OnRow skips what was written). As often as the
    # SQL statement retry allows (Get-SISqlStatementRetryWaits), with its waits; anything else is thrown as before.
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][string]$Sql, $Params, [Parameter(Mandatory)][scriptblock]$OnRow,
          [scriptblock]$OnRetry, [scriptblock]$Sleep)
    $waits = @(5, 15, 45); if (Get-Command -Name Get-SISqlStatementRetryWaits -ErrorAction SilentlyContinue) { try { $waits = @(Get-SISqlStatementRetryWaits) } catch { } }
    if (-not $Sleep) { $Sleep = { param($s) if ($s -gt 0) { Start-Sleep -Seconds $s } } }
    # an error of the CALLER's own work (a write of its rows) is never read again here: only the read's own error is retried
    $__rtOnRow = $OnRow   # (a name of its own: inside the stream reader $OnRow is the reader's parameter)
    $each = { param($r) try { & $__rtOnRow $r } catch { try { $_.Exception.Data['SIRtCallback'] = $true } catch { }; throw } }
    $try = 0
    while ($true) {
        try {
            if (Get-Command -Name Invoke-SIDataSqlStream -ErrorAction SilentlyContinue) { return (Invoke-SIDataSqlStream -Invoke $Invoke -Sql $Sql -Params $Params -OnRow $each) }
            $n = 0L
            $ans = & $Invoke $Sql $Params 'reader'
            foreach ($a in @($ans)) { foreach ($r in @($a)) { if ($null -eq $r) { continue }; $n++; $null = & $each $r } }
            return $n
        } catch {
            $err = $_
            if (-not $OnRetry -or $try -ge @($waits).Count -or -not (Test-SIRemediationTaskTransient $err)) { throw }
            $w = [int]@($waits)[$try]; $try++
            Write-Host ('       remediation tasks: the read broke on a temporary SQL error ({0}) -- read again from the last part written in {1} s ({2}/{3})' -f ((([string]$err.Exception.Message) -split "`n")[0]), $w, $try, @($waits).Count) -ForegroundColor DarkYellow
            & $OnRetry
            & $Sleep $w
        }
    }
}

function Test-SIRemediationTaskTransient {
    <# A temporary SQL error (Test-SISqlStatementTransient, or an exception the seam marked transient-sql), anywhere in the chain. #>
    param($ErrorRecord)
    $ex0 = $(if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord })
    for ($x = $ex0; $null -ne $x; $x = $x.InnerException) { if ($x.Data -and $x.Data.Contains('SIRtCallback')) { return $false } }
    try { if ((Get-Command -Name Test-SISqlStatementTransient -ErrorAction SilentlyContinue) -and (Test-SISqlStatementTransient $ErrorRecord)) { return $true } } catch { }
    $ex = $(if ($ErrorRecord -is [System.Management.Automation.ErrorRecord]) { $ErrorRecord.Exception } else { $ErrorRecord })
    for ($x = $ex; $null -ne $x; $x = $x.InnerException) { if ($x.Data -and $x.Data.Contains('SIRtCallback')) { return $false } }
    while ($null -ne $ex) { if ($ex.Data -and $ex.Data.Contains('SIErrorClass') -and [string]$ex.Data['SIErrorClass'] -eq 'transient-sql') { return $true }; $ex = $ex.InnerException }
    $false
}

function Invoke-SIRemediationTaskEvidence {
    <#
        THE BUNDLED SPLIT: every software unit on a CI (Get-SIRemediationTaskSoftwareSql) against the CI's software evidence
        (Get-SISoftwareEvidence, its Defender devices, a page of about -DevicesPerPage devices at a time) -> the build's split rows
        (Get-SIRemediationTaskBundledUnits): one row per bundled application, and one that says the evidence was read (its
        Paths: every path on disk of that software, in full -- empty when only a registry row was read).
        A PAGE WHOSE EVIDENCE READ FAILS does not fail the build: the CIs of that page are UNKNOWN this run (Held -- the build
        keeps every task of theirs exactly as it was; never a plain task guessed for a bundled copy, never one closed), the
        other pages build as usual. Returns @{ Units; Read; Bundled; Held (the owner keys held); Failed (pages); Error }.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)][string]$BuildId,
          [Parameter(Mandatory)][string[]]$Fields, [int]$DevicesPerPage = 500, [scriptblock]$ReadEvidence,
          # #1484 only the CIs this build works out (the carried ones keep their tasks; their evidence is not read)
          [switch]$Changes)
    if (-not $ReadEvidence) { $ReadEvidence = { param($Inv, $Ids) Get-SISoftwareEvidence -Invoke $Inv -DeviceIds $Ids } }
    $sql = (Get-SIRemediationTaskSoftwareSql -Changes:$Changes).Replace('{SIG}', (Get-SIRemediationTaskSigExpr -Fields $Fields))
    $res = [pscustomobject]@{ Units = 0; Read = 0; Bundled = 0; Held = (New-Object System.Collections.Generic.List[string]); Failed = 0; Error = '' }
    $cur = @{ Key = $null; Done = $null; Seen = $false }
    $g = { param($r, $n) $x = $r[$n]; if ($x -is [System.DBNull]) { $null } else { $x } }
    # #1399 (owner 2026-11-26: "memory issues must not be a problem in any step"): the (CI x software unit) rows are READ ROW BY
    # ROW in their owner order (the statement sorts by OwnerKey) -- an owner is complete when the next one starts, and only the
    # owners of the page being filled are held (about -DevicesPerPage devices), never every row of the collection
    # RESUMABLE + EXACT (#1399 review): the statement sorts the owners BINARY (COLLATE Latin1_General_BIN2) and an owner change is
    # an ordinal compare -- the same order SQL gives; a read broken by a temporary SQL error starts again after the last owner
    # WRITTEN, the owners not yet written dropped and read again
    $owners = New-Object System.Collections.Specialized.OrderedDictionary ([StringComparer]::Ordinal)
    $page = New-Object System.Collections.Generic.List[string]
    $pageDevs = New-Object System.Collections.Generic.List[string]
    $flush = {
        if ($page.Count -eq 0) { return }
        $ev = @()
        if ($pageDevs.Count -gt 0) {
            try { $ev = @(& $ReadEvidence $Invoke ([string[]]$pageDevs.ToArray())) }
            catch {
                # this page's CIs are UNKNOWN this run: held as they are (the other pages go on)
                $res.Failed++; if (-not $res.Error) { $res.Error = $_.Exception.Message }
                foreach ($o in $page) { $res.Held.Add([string]$o); $res.Units += $owners[$o].Units.Count; $owners.Remove($o) }
                $cur.Done = $page[$page.Count - 1]
                $page.Clear(); $pageDevs.Clear()
                return
            }
        }
        $ix = @{}
        foreach ($e in $ev) {
            if ($null -eq $e) { continue }
            $k = ('{0}|{1}|{2}' -f ([string](Get-SIEvValue $e 'DeviceId')).ToLowerInvariant(), ([string](Get-SIEvValue $e 'Product')).Trim().ToLowerInvariant(), ([string](Get-SIEvValue $e 'Version')).Trim())
            if (-not $ix.ContainsKey($k)) { $ix[$k] = New-Object System.Collections.Generic.List[object] }
            $ix[$k].Add($e)
            # #1373 every version of a product on a device (a Defender recommendation names the software, not a version)
            $k2 = ('{0}|{1}|*' -f ([string](Get-SIEvValue $e 'DeviceId')).ToLowerInvariant(), ([string](Get-SIEvValue $e 'Product')).Trim().ToLowerInvariant())
            if (-not $ix.ContainsKey($k2)) { $ix[$k2] = New-Object System.Collections.Generic.List[object] }
            $ix[$k2].Add($e)
        }
        $out = New-Object System.Collections.Generic.List[object]
        foreach ($o in $page) {
            $own = $owners[$o]
            foreach ($u in $own.Units) {
                $prod = [string](& $g $u 'Product'); $vend = [string](& $g $u 'Vendor'); $ver = [string](& $g $u 'Version')
                $match = New-Object System.Collections.Generic.List[object]
                foreach ($d in $own.Devices) {
                    $k = ('{0}|{1}|{2}' -f $d, $prod.Trim().ToLowerInvariant(), $(if ($ver.Trim()) { $ver.Trim() } else { '*' }))
                    if (-not $ix.ContainsKey($k)) { continue }
                    foreach ($e in $ix[$k]) { if (-not $vend -or ([string](Get-SIEvValue $e 'Vendor')).Trim().ToLowerInvariant() -eq $vend.Trim().ToLowerInvariant()) { $match.Add($e) } }
                }
                $b = Get-SIRemediationTaskBundledUnits -Rows $match.ToArray() -Product $prod -Version $ver
                if (-not $b.Known) { continue }
                $res.Read++
                $keep = [bool]$b.KeepPlain
                $out.Add([ordered]@{ o = $o; p = $prod; v = $vend; r = $ver; keep = $keep; k = $null; n = $null; a = $null; x = [string]$b.DiskPaths; t = $null; pp = [string]$b.PlainPaths })
                foreach ($x in @($b.Units)) {
                    $res.Bundled++
                    $t = $null; if ($null -ne $x.EvidenceAt) { $t = ([datetime]$x.EvidenceAt).ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) }
                    $out.Add([ordered]@{ o = $o; p = $prod; v = $vend; r = $ver; keep = $keep; k = $x.TaskKey; n = $x.TaskName; a = $x.Application; x = $x.Paths; t = $t; av = [string]$x.ApplicationVersion })
                }
            }
        }
        $null = Write-SIRemediationTaskStage -Invoke $Invoke -BuildId $BuildId -Part 'split' -Rows $out
        foreach ($o in $page) { $res.Units += $owners[$o].Units.Count; $owners.Remove($o) }
        $cur.Done = $page[$page.Count - 1]
        $page.Clear(); $pageDevs.Clear()
    }
    # an owner whose rows are all read joins the page (the page is written first when the owner's devices would overflow it)
    $addOwner = {
        param([string]$o)
        $devs = @($owners[$o].Devices)
        if ($pageDevs.Count -gt 0 -and ($pageDevs.Count + $devs.Count) -gt $DevicesPerPage) { & $flush }
        $page.Add([string]$o)
        foreach ($d in $devs) { if (-not $pageDevs.Contains($d)) { $pageDevs.Add($d) } }
    }
    $onRow = {
        param($r)
        if ($null -eq $r) { return }
        $o = [string](& $g $r 'OwnerKey')
        if ($null -ne $cur.Done -and [string]::CompareOrdinal($o, $cur.Done) -le 0) { return }
        $cur.Seen = $true
        if ($null -eq $cur.Key -or -not [string]::Equals($cur.Key, $o, [StringComparison]::Ordinal)) {
            if ($null -ne $cur.Key) { & $addOwner $cur.Key }
            if ($owners.Contains($o)) { $cur.Key = $o }
            else {
                $devs = @(([string](& $g $r 'DeviceIds')).Split(';') | ForEach-Object { $_.Trim().ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
                $owners[$o] = @{ Devices = $devs; Units = (New-Object System.Collections.Generic.List[object]) }
                $cur.Key = $o
            }
        }
        $owners[$cur.Key].Units.Add($r)
    }
    $null = Invoke-SIRemediationTaskRows -Invoke $Invoke -Sql $sql -Params @{ CollectionId = [string]$CollectionId; BuildId = $BuildId } -OnRow $onRow `
        -OnRetry { $owners.Clear(); $page.Clear(); $pageDevs.Clear(); $cur.Key = $null }
    if (-not $cur.Seen) { return $res }
    if ($null -ne $cur.Key) { & $addOwner $cur.Key }
    & $flush
    $res
}

#region #1484 THE REMEDIATION TASKS FROM CHANGES (SCALE-3, owner 2026-11-28: "Finish SCALE-3" / "we have only one model now"; the
# ONE switch SI_Data_OneModel -- on = this, off = the full build exactly as before, kept as the backup; never both in one run).
# A CI whose inputs did not change since the previous build, and whose previous build changed nothing (Stable), is CARRIED: its
# rows are copied from the previous build with the per-run fields set exactly as the full build sets them (CollectionId; LastSeen
# of a task worked out from the collection = the collection's time; a link's FindingId = the newest collection's row of the same
# content -- the lowest id, as the full build picks it; the closed-task retention applied). Every other CI is built by the
# statements of the full build, unchanged. THE INPUTS of a CI (Get-SIRemediationTaskInputSql): every value the build reads for it --
# each finding row (Get-SIRemediationTaskRowHashSql), its lifecycle rows (CiFindingState), its CI row and its assets' departments,
# its devices' software evidence (trusted only where the evidence write recorded the device's content in that same run), its
# folded findings -- plus ONE fingerprint of the whole build (statements, code files, field map, value maps, settings): any change
# = every CI built. THE CHECK, ON DEMAND (-CheckAll; 3.1.66 owner "i propose these chk go out": no run makes it -- the proof
# lives in the tests before release): every carriable CI built in full instead and compared, every column, with its carry; a
# difference = the collection is NOT marked, it is built again with every CI in full before it is published, a WARNING, and the
# next run builds in full again.

function Resolve-SIRemediationTaskOneModel {
    <# The run's SI_Data_OneModel ('on' | 'off') through the ONE shared reader (SI-DataOneModel.ps1). Never throws; on by default. #>
    param([scriptblock]$Invoke)
    try {
        if (-not (Get-Command -Name Read-SIDataOneModelMode -ErrorAction SilentlyContinue)) {
            $p = Join-Path $PSScriptRoot 'SI-DataOneModel.ps1'
            if ([IO.File]::Exists($p)) { . $p }
        }
        if (Get-Command -Name Read-SIDataOneModelMode -ErrorAction SilentlyContinue) { return [string](Read-SIDataOneModelMode -Invoke $Invoke).Mode }
    } catch { }
    'on'
}

function Get-SIRemediationTaskChangeSchemaSql {
    <# 1 when the database has what the build from changes needs (the updater adds it); 0 = the full build this run. #>
    "SELECT CASE WHEN OBJECT_ID('sidata.RemediationTaskBuildInput') IS NOT NULL AND OBJECT_ID('sidata.RemediationTaskCiInput') IS NOT NULL AND OBJECT_ID('sidata.RemediationTaskLinkInput') IS NOT NULL" +
    " AND OBJECT_ID('sidata.RemediationTaskRowStage') IS NOT NULL AND COL_LENGTH('sidata.RemediationTaskRowStage', 'AssetKey') IS NOT NULL AND COL_LENGTH('sidata.RemediationTaskRowStage', 'SigHash') IS NOT NULL AND COL_LENGTH('sidata.RemediationTaskRowStage', 'CtxHash') IS NOT NULL AND COL_LENGTH('sidata.RemediationTaskBuildInput', 'BaseId') IS NOT NULL AND COL_LENGTH('sidata.RemediationTaskBuildInput', 'BuildId') IS NOT NULL AND COL_LENGTH('sidata.RemediationTaskLinkInput', 'FindingId') IS NOT NULL AND COL_LENGTH('sidata.RemediationTaskLinkInput', 'OwnerKey') IS NOT NULL" +
    " AND COL_LENGTH('sidata.SoftwareEvidenceDevice', 'HashAt') IS NOT NULL AND COL_LENGTH('sidata.SoftwareEvidenceDevice', 'HasBundled') IS NOT NULL AND OBJECT_ID('sidata.FindingEvidence') IS NOT NULL" +
    " AND OBJECT_ID('sidata.CiFindingState') IS NOT NULL THEN 1 ELSE 0 END;"
}

function Get-SIRemediationTaskDirtySql {
    <# PURE. ' AND <the owner is one this build works out>' (RemediationTaskCiInput.Dirty of collection -Collection). #>
    param([Parameter(Mandatory)][string]$Collection, [string]$Owner = 'LEFT(o.OwnerKey, 450)')
    " AND EXISTS (SELECT 1 FROM sidata.RemediationTaskCiInput AS dci WHERE dci.CollectionId = $Collection AND dci.OwnerKey = $Owner AND dci.Dirty = 1)"
}

function Get-SIRemediationTaskListsCutSql {
    <# PURE. #1403 a finding's lists are NOT complete: the report says so (si_affected_software_complete false), or its product
       list fills its column and NO document could be read to read it in full -- never merely because the list is long. #1821 -Narrow: over a finding that needs no document (its product
       list does not fill its column), so only what the report says counts. #>
    param([switch]$Narrow)
    if ($Narrow) { return "CASE WHEN LOWER(LTRIM(RTRIM(ISNULL(f.AffectedSoftwareComplete, N'')))) = N'false' THEN 1 ELSE 0 END" }
    "CASE WHEN LOWER(LTRIM(RTRIM(ISNULL(f.AffectedSoftwareComplete, N'')))) = N'false' THEN 1 WHEN DATALENGTH(f.AffectedProduct) >= 800 AND (SELECT TOP (1) COALESCE(NULLIF(jx.[a], N''), NULLIF(jx.[b], N'')) FROM OPENJSON(CASE WHEN $(Get-SIDataJsonObjectTestSql 'f.DetailJson') THEN f.DetailJson END) WITH ([a] nvarchar(max) N'$.si_affected_product', [b] nvarchar(max) N'$.SI_AffectedProduct') AS jx) IS NULL THEN 1 ELSE 0 END"
}

function Get-SIRemediationTaskValueSql {
    <# PURE. One value as exact text for a hash: s text, i whole number / bit, f float (its 8 bytes), d date-time (ISO), b binary
       (hex); NULL kept apart from every value. #>
    param([Parameter(Mandatory)][string]$Expr, [Parameter(Mandatory)][ValidateSet('s', 'i', 'f', 'd', 'b')][string]$Type)
    switch ($Type) {
        's' { "ISNULL(N'+' + CONVERT(nvarchar(max), $Expr), N'-')" }
        'i' { "ISNULL(N'+' + CONVERT(nvarchar(40), $Expr), N'-')" }
        'f' { "ISNULL(N'+' + CONVERT(varchar(20), CONVERT(varbinary(8), $Expr), 2), N'-')" }
        'd' { "ISNULL(N'+' + CONVERT(varchar(40), $Expr, 126), N'-')" }
        'b' { "ISNULL(N'+' + CONVERT(varchar(max), $Expr, 2), N'-')" }
    }
}

function Get-SIRemediationTaskOutColumns {
    <# PURE. The columns of the task table (-Table Task) or the link table (-Table Link), in the table's order, with their
       hash type -- EVERY column (a guard test compares this list with the database catalog). #>
    param([Parameter(Mandatory)][ValidateSet('Task', 'Link')][string]$Table)
    $t = 'CollectionId:i TaskId:b OwnerKey:s CiId:s AssetKey:s AssetName:s TaskKey:s TaskName:s Kind:s Product:s Vendor:s Version:s Application:s ApplicationPaths:s EvidenceAt:d Findings:i Cves:i HighestSeverity:s MaxRiskScore:f MaxWeightedRisk:f Tier:i SecurityDomain:s DepartmentId:i Departments:i CiOwner:s CiDepartment:s CmdbId:s FirstSeen:d LastSeen:d State:s ClosedAt:d ClosedWhy:s ReopenCount:i InThisCollection:i RowHash:b ChangedAt:d SentInScope:i TaskKeyHash:b Channel:s HighestRiskRating:s ApplicationVersion:s WhatToDo:s RecommendedUpdate:s RemediationSteps:s CveList:s ExploitAvailable:i EndOfSupport:s EndOfSupportDate:d DueDate:d FirstDetected:d WithinAcceptedLifecycle:s DetectedPaths:s AssetType:s AssetOs:s AssetIp:s AssetEnvironment:s InternetExposed:i AlsoReportedBy:s ContextHash:b SoftwareListsComplete:s LeftOutBy:s'
    $l = 'CollectionId:i TaskId:b FindingKey:s OwnerKey:s FindingId:i Cve:s Title:s Severity:s RiskScore:f Version:s InThisCollection:i SentInScope:i Category:s Subcategory:s RiskRating:s SecurityDomain:s WeightedRisk:f Tier:i'
    $src = $(if ($Table -eq 'Task') { $t } else { $l })
    foreach ($x in $src.Split(' ')) { $p = $x.Split(':'); [pscustomobject]@{ Name = $p[0]; Type = $p[1] } }
}

function Get-SIRemediationTaskDiffSql {
    <# PURE. INSERT #dd (OwnerKey): the owners of -Owners (a table or query with OwnerKey) whose task or link rows differ between
       side A and side B (-TaskA / -TaskB / -LinkA / -LinkB: 'table|condition', the condition with {0} for the alias) -- EXACT
       (binary collation; NULL equal to NULL only; every column but CollectionId), row by row on the rows' own keys (TaskId; TaskId
       + FindingKey): a row on one side only, or a row whose columns differ. -Loose (the "changed nothing" test of a CI's build
       against its base): also without the per-run fields -- the LastSeen of a task worked out from the collection and a link's
       FindingId. No hashing and no sort of whole sets: each row is compared with its counterpart found by key. #>
    param([Parameter(Mandatory)][string]$Owners, [Parameter(Mandatory)][string]$TaskA, [Parameter(Mandatory)][string]$TaskB,
          [Parameter(Mandatory)][string]$LinkA, [Parameter(Mandatory)][string]$LinkB, [switch]$Loose)
    $cols = {
        param([string]$Table, [string]$A)
        $out = New-Object System.Collections.Generic.List[string]
        foreach ($c in @(Get-SIRemediationTaskOutColumns -Table $Table)) {
            if ($c.Name -eq 'CollectionId') { continue }
            if ($Loose -and $Table -eq 'Link' -and $c.Name -eq 'FindingId') { continue }
            $e = $A + '.' + $c.Name
            if ($Loose -and $Table -eq 'Task' -and $c.Name -eq 'LastSeen') { $e = "CASE WHEN $A.InThisCollection = 1 THEN NULL ELSE $A.LastSeen END" }
            if ($c.Type -eq 's') { $e = $e + ' COLLATE Latin1_General_BIN2' }
            $out.Add($e)
        }
        $out -join ', '
    }
    $one = {
        param([string]$Table, [string]$SideA, [string]$SideB, [string]$Key)
        $a = $SideA.Split('|'); $b = $SideB.Split('|')
        $wa = $a[1] -f 'a'; $wb = $b[1] -f 'b'; $wb2 = $b[1] -f 'z'; $wa2 = $a[1] -f 'z'
        $on = $(if ($Key -eq 'Task') { 'b.TaskId = a.TaskId' } else { 'b.TaskId = a.TaskId AND b.FindingKey = a.FindingKey' })
        $onz = $(if ($Key -eq 'Task') { 'z.TaskId = b.TaskId' } else { 'z.TaskId = b.TaskId AND z.FindingKey = b.FindingKey' })
        $ca = & $cols $Table 'a'; $cb = & $cols $Table 'b'
        "    INSERT #dd (OwnerKey) SELECT a.OwnerKey FROM $($a[0]) AS a LEFT JOIN $($b[0]) AS b ON $on AND $wb`n" +
        "    WHERE $wa AND EXISTS (SELECT 1 FROM $Owners AS ow WHERE ow.OwnerKey = a.OwnerKey) AND (b.TaskId IS NULL OR EXISTS (SELECT $ca EXCEPT SELECT $cb));`n" +
        "    INSERT #dd (OwnerKey) SELECT b.OwnerKey FROM $($b[0]) AS b`n" +
        "    WHERE $wb AND EXISTS (SELECT 1 FROM $Owners AS ow WHERE ow.OwnerKey = b.OwnerKey) AND NOT EXISTS (SELECT 1 FROM $($a[0]) AS z WHERE $onz AND $wa2);"
    }
    (& $one 'Task' $TaskA $TaskB 'Task') + "`n" + (& $one 'Link' $LinkA $LinkB 'Link')
}

function Get-SIRemediationTaskRowHashSql {
    <# PURE. The SHA-256 of ONE finding row f as the build reads it (the key parts sp / o / k of Get-SIRemediationTaskKeyApplySql,
       sg.SigHash -- its signature, worked out once -- #rep, @c and @life in scope): every column of #f and of the task's context,
       whether its report is complete this run (Own), its lifecycle-risk mark and the evidence folded onto it. Each text value is
       hashed on its own (never one long text that could be cut), NULL kept apart from ''. A guard test requires every finding
       column the build and its context read to be here.
       #1821 -Narrow: the SAME hash over a row f of the narrow findings that needs no document -- the whole remediation text's hash
       is the one the narrow findings keep. #>
    param([Parameter(Mandatory)][string[]]$Fields, [switch]$Narrow)
    $h = { param($e) "ISNULL(CONVERT(varchar(64), HASHBYTES('SHA2_256', $e), 2), '-')" }
    # the text columns in GROUPS whose longest possible text stays under 4,000 characters (a CONCAT without a MAX value is cut
    # there -- never reached), each group hashed once; the long ones (FixRemediation 4,000, FixRemediationFull MAX) on their own
    $v = { param($e) "ISNULL(N'+' + $e, N'-')" }
    $grp = { param([string[]]$c) & $h ("CONCAT(N'', " + (($c | ForEach-Object { & $v $_ }) -join ', NCHAR(31), ') + ')') }
    $parts = New-Object System.Collections.Generic.List[string]
    # (900 + 256 + 256 + 14 + 400 x 4 + 100 + 30 + 128 + 256 = 3,540, plus the separators)
    $parts.Add((& $grp @('f.RaFindingKey', 'f.ConfigurationId', 'k.FKey', 'k.Typ', 'f.AssetKey', 'f.AssetName', 'f.ContextCmdbName', 'f.CmdbName', 'f.Cve', 'f.Severity', 'f.SecurityDomain', 'f.ReportName')))
    # (1,000 + 16 + 256 + 256 + 2,000 + 8 = 3,536)
    $parts.Add((& $grp @('f.Title', 'f.RiskRating', 'f.Category', 'f.Subcategory', 'f.FixRecommendedUpdate', 'f.AffectedSoftwareComplete')))
    # (400 + 400 = 800)
    $parts.Add((& $grp @('f.EosStatus', 'f.AffectedProduct')))
    $parts.Add((& $h 'f.FixRemediation'))
    $parts.Add($(if ($Narrow) { "ISNULL(CONVERT(varchar(64), f.FixRemediationFullHash, 2), '-')" } else { & $h 'f.FixRemediationFull' }))
    # the signature: the grouping rule's fields (Get-SIRemediationTaskSigExpr, worked out once into sg.SigHash)
    $parts.Add("CONVERT(varchar(64), sg.SigHash, 2)")
    foreach ($c in 'f.RiskScore', 'f.RiskScoreWeighted') { $parts.Add(("ISNULL(CONVERT(varchar(20), CONVERT(varbinary(8), {0}), 2), '-')" -f $c)) }
    foreach ($c in 'f.Tier', 'f.DepartmentId', 'f.HasExploit', 'f.ExemptionId') { $parts.Add(("ISNULL(CONVERT(varchar(30), {0}), '-')" -f $c)) }
    foreach ($c in 'f.CarriedFrom', 'f.EosDate', 'f.FixDueDate', 'f.SourceFirstDetected') { $parts.Add(("ISNULL(CONVERT(varchar(40), {0}, 126), '-')" -f $c)) }
    $parts.Add("CASE WHEN f.CarriedFrom IS NULL AND EXISTS (SELECT 1 FROM #rep AS r WHERE r.ReportName = f.ReportName) THEN 'own' ELSE '-' END")
    $parts.Add(("CONVERT(varchar(1), {0})" -f (Get-SIRemediationTaskListsCutSql -Narrow:$Narrow)))
    $parts.Add("CASE WHEN @life = 1 AND EXISTS (SELECT 1 FROM sidata.FindingLifecycleRisk AS lr WHERE lr.CollectionId = @c AND lr.FindingId = f.FindingId) THEN 'life' ELSE '-' END")
    # the evidence folded onto the finding: its key's hash, worked out ONCE per key of the collection (#feh,
    # Get-SIRemediationTaskEvidenceHashSql) -- the same value the per-row read gave before (speed lane D2), never a read per row
    $parts.Add("ISNULL(CONVERT(varchar(64), feh.H, 2), '-')")
    "HASHBYTES('SHA2_256', CONCAT('', " + ($parts -join ", '|', ") + '))'
}

function Test-SIRemediationTaskRowCarry {
    <# '1' when the finding hashes (sidata.FindingHash, SI-DataChangedSet.ps1) of BOTH collections are made for the same field list
       and are current -- no rewrite of either collection's rows after them (the collection's marks, as the changed set reads
       them) -- else '0' (every finding hashed, as before). Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [Parameter(Mandatory)][long]$BaseId, [scriptblock]$Log = { param($l, $m) })
    try {
        if (-not (Get-Command -Name Get-SIDataChangedSetStampExpr -ErrorAction SilentlyContinue)) { $p = Join-Path $PSScriptRoot 'SI-DataChangedSet.ps1'; if ([IO.File]::Exists($p)) { . $p } }
        if (-not (Get-Command -Name Get-SIDataChangedSetStampExpr -ErrorAction SilentlyContinue)) { return '0' }
        $have = Get-SIDataChangedSetStampColumns -Invoke $Invoke
        $sx = Get-SIDataChangedSetStampExpr -Alias 'c' -Have $have; $shx = Get-SIDataChangedSetStampHashExpr -Alias 'c' -Have $have
        $rows = @(@(& $Invoke "SET NOCOUNT ON; IF OBJECT_ID('sidata.FindingHashState') IS NOT NULL SELECT c.CollectionId AS C, s.HashSet AS S, CASE WHEN s.StampHash = $shx AND s.BuiltAt IS NOT NULL AND ($sx IS NULL OR $sx <= s.BuiltAt) THEN 1 ELSE 0 END AS Ok FROM sidata.Collection AS c JOIN sidata.FindingHashState AS s ON s.CollectionId = c.CollectionId WHERE c.CollectionId IN (CONVERT(int, @A), CONVERT(int, @B));" @{ A = [string]$CollectionId; B = [string]$BaseId } 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        if ($rows.Count -ne 2) { return '0' }
        $sets = @($rows | ForEach-Object { ([string]$_['S']).Trim() } | Select-Object -Unique)
        if ($sets.Count -ne 1 -or -not $sets[0]) { return '0' }
        if (@($rows | Where-Object { [int]$_['Ok'] -ne 1 }).Count) { return '0' }
        '1'
    } catch { & $Log 'INFO' ('remediation tasks: whether the finding hashes are current could not be read ({0}) -- every finding is hashed' -f $_.Exception.Message); '0' }
}

function Get-SIRemediationTaskCtxHashSql {
    <# PURE. 3.1.66 THE CONTEXT of ONE finding row f in its collection (#rep, @life, @c, #feh as feh in scope) -- the parts of its row
       hash (Get-SIRemediationTaskRowHashSql) that are NOT its own columns: whether its report is complete this run, its
       lifecycle-risk mark, the evidence folded onto it. Kept with the working row: a finding's hashes are carried from the base
       build only when its finding hash AND this context are the base's.
       3.1.66 review B (M2): -Fields given -- also every column the row hash and the signature read that the finding hash leaves
       out (the PREPARED view columns: due date, end of support, CMDB name, ... -- Get-SIRemediationTaskPreparedColumns), each
       NULL-marked, length-prefixed, as bytes: a release that fills one of them otherwise hashes the finding again.
       #1821 the whole remediation text goes in as its SHA-256 (never its bytes): the narrow findings keep that hash, so both give
       the same context (-Narrow: over a row f of the narrow findings). #>
    param([string[]]$Fields, [switch]$Narrow)
    $prep = ''
    if ($Fields) {
        $pc = [string[]](Get-SIRemediationTaskPreparedColumns -Fields $Fields)
        if ($pc.Count) { $prep = ", '|', CONVERT(varchar(64), HASHBYTES('SHA2_256', " + ((@($pc | ForEach-Object { if ($_ -eq 'FixRemediationFull') { "ISNULL(0x01 + {0}, 0x00)" -f $(if ($Narrow) { 'f.FixRemediationFullHash' } else { "HASHBYTES('SHA2_256', f.FixRemediationFull)" }); return }; 'CASE WHEN f.[{0}] IS NULL THEN 0x00 ELSE 0x01 + CAST(DATALENGTH(f.[{0}]) AS binary(4)) + CAST(f.[{0}] AS varbinary(max)) END' -f $_ })) -join ' + ') + '), 2)' }
    }
    "HASHBYTES('SHA2_256', CONCAT(CASE WHEN f.CarriedFrom IS NULL AND EXISTS (SELECT 1 FROM #rep AS r WHERE r.ReportName = f.ReportName) THEN 'own' ELSE '-' END, '|', " +
    "CASE WHEN @life = 1 AND EXISTS (SELECT 1 FROM sidata.FindingLifecycleRisk AS lr WHERE lr.CollectionId = @c AND lr.FindingId = f.FindingId) THEN 'life' ELSE '-' END, '|', " +
    "ISNULL(CONVERT(varchar(64), feh.H, 2), '-')$prep))"
}

function Get-SIRemediationTaskPreparedColumns {
    <# The columns of sidata.Finding the row hash and the signature read (alias f) that the finding hash leaves OUT -- the
       prepared view columns and the contract's NotHashed (SI-DataChangedSet.ps1 Get-SIDataFindingHashExcluded over the shipped
       view-stored-columns list) -- in ordinal order. The finding's id, collection and document are not columns of its content
       (the document is in the finding hash without the run's own time). When the list cannot be read: EVERY column they read
       (never fewer). #>
    param([Parameter(Mandatory)][string[]]$Fields)
    $text = (Get-SIRemediationTaskRowHashSql -Fields $Fields) + "`n" + (Get-SIRemediationTaskSigExpr -Fields $Fields)
    $read = New-Object 'System.Collections.Generic.SortedSet[string]' ([StringComparer]::Ordinal)
    foreach ($m in [regex]::Matches($text, '\bf\.\[?([A-Za-z_][A-Za-z0-9_]*)\]?')) { [void]$read.Add($m.Groups[1].Value) }
    foreach ($x in 'FindingId', 'CollectionId', 'DetailJson') { [void]$read.Remove($x) }
    $ex = $null
    try {
        if (-not (Get-Command -Name Get-SIDataFindingHashExcluded -ErrorAction SilentlyContinue)) { $p = Join-Path $PSScriptRoot 'SI-DataChangedSet.ps1'; if ([IO.File]::Exists($p)) { . $p } }
        if (-not (Get-Command -Name Get-SIViewStoredColumns -ErrorAction SilentlyContinue)) { $p = Join-Path $PSScriptRoot 'SI-DataViewContext.ps1'; if ([IO.File]::Exists($p)) { . $p } }
        $list = Get-SIViewStoredColumns
        if ($list) { $ex = Get-SIDataFindingHashExcluded -List $list }
    } catch { $ex = $null }
    , [string[]]@($read | Where-Object { $null -eq $ex -or $ex.Contains($_) })
}
function Get-SIRemediationTaskEvidenceHashSql {
    <# PURE. #feh (CanonicalKey, H): per finding key of collection @c, the SHA-256 over its folded evidence rows' own hashes in
       order -- EXACTLY the value the row hash read per finding before (SELECT ... WHERE e.CanonicalKey = f.RaFindingKey): the
       key's rows grouped under the database's own comparison (SELECT INTO keeps the column's collation), so a finding row finds
       its key's group by the same equality it found the rows by; a key without evidence has no row ('-' in the row hash). #>
    $s = { param($e) Get-SIRemediationTaskValueSql -Expr $e -Type 's' }
    "SELECT z.CanonicalKey, HASHBYTES('SHA2_256', STRING_AGG(CONVERT(varchar(max), CONVERT(varchar(64), z.H, 2)), '') WITHIN GROUP (ORDER BY z.H)) AS H INTO #feh`n" +
    "FROM (SELECT e.CanonicalKey, HASHBYTES('SHA2_256', CONCAT($(& $s 'e.OwnKey'), NCHAR(31), $(& $s 'e.ReportName'), NCHAR(31), $(& $s 'e.Title'), NCHAR(31), $(& $s 'e.ConfigurationId'))) AS H FROM sidata.FindingEvidence AS e WHERE e.CollectionId = @c) AS z`n" +
    "GROUP BY z.CanonicalKey;"
}

function Get-SIRemediationTaskInputSql {
    <#
        #1484 THE INPUTS of collection @CollectionId's CIs over its base @BaseId, for build @BuildId: every finding row's content
        (sidata.RemediationTaskRowStage), each CI's InputHash, and which CIs are carried (Dirty = 0), built (Dirty = 1) or built
        as the check (Sample = 1) -- written to sidata.RemediationTaskCiInput. A CI is carried only when the base was built from
        changes with the same @Fingerprint and lifecycle marker and no difference in its check, the CI's InputHash equals the
        base's, the base's build of it changed nothing (Stable) and every link of the base finds its finding row again.
        @Force = 1: every CI built. Answers Owners, Carry, Sampled, Why (why every CI is built; NULL = from changes), Life.
        #1821 -Narrow: the finding rows are read from this run's narrow findings (sidata.FindingNarrow, filled whole for this
        collection: the caller checks) -- read in one pass over about 2 KB a row. Reading each finding's document was 80-90 % of
        this statement at the large installs: about 11 KB a row kept apart from it, fetched one page at a time. Only the findings
        whose lists do not fit their column (Get-SIRemediationTaskNeedsDocSql) still read it (DocRows). THE SAME ROWS and hashes.
    #>
    param([Parameter(Mandatory)][string[]]$Fields, [switch]$Narrow)
    $s = { param($e) Get-SIRemediationTaskValueSql -Expr $e -Type 's' }
    $text = @'
SET NOCOUNT ON;
SET XACT_ABORT ON;
DECLARE @c INT = CONVERT(int, @CollectionId), @b INT = TRY_CONVERT(int, NULLIF(@BaseId, N'')), @bid UNIQUEIDENTIFIER = CONVERT(uniqueidentifier, @BuildId),
        @fp BINARY(32) = CONVERT(binary(32), @Fingerprint, 2), @forceAll BIT = CONVERT(bit, @Force), @sampleAll BIT = CONVERT(bit, ISNULL(NULLIF(@CheckAll, N''), N'0'));
DECLARE @ct DATETIME2(3) = (SELECT CollectionTime FROM sidata.Collection WHERE CollectionId = @c);
-- the reports of this collection that are COMPLETE (exactly as the build lists them)
DECLARE @runOk BIT = ISNULL((SELECT CASE WHEN NULLIF(x.RaPartialReason, N'') IS NULL OR x.RaPartialScope = N'reports' THEN 1 ELSE 0 END FROM sidata.Collection AS x WHERE x.CollectionId = @c), 0);
CREATE TABLE #rep (ReportName NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
IF @runOk = 1 AND OBJECT_ID('sidata.RaReportStatus') IS NOT NULL
    INSERT #rep (ReportName) SELECT DISTINCT s.ReportName FROM sidata.RaReportStatus AS s WHERE s.CollectionTime = @ct AND s.Grain = N'Detailed' AND s.State = N'Complete';
DECLARE @life BIT = 0;
IF EXISTS (SELECT 1 FROM sidata.KeyFigure AS kf WHERE kf.CollectionId = @c AND kf.Block = N'meta' AND kf.Figure = N'lifecycle_rows') SET @life = 1;
-- every finding row's content, once
DECLARE @ph NVARCHAR(400) = N'', @pt DATETIME2(3) = SYSUTCDATETIME(), @nRows BIGINT = 0, @nDocRows BIGINT = -1;
DELETE FROM sidata.RemediationTaskRowStage WHERE BuildId = @bid;
-- (speed lane D2) the evidence folded onto each finding key, once per key -- the row hash reads it by key (the same value)
IF OBJECT_ID('tempdb..#feh') IS NOT NULL DROP TABLE #feh;
{FEH}
-- 3.1.66 (owner 2026-12-01 "all phases" on changed rows only) A FINDING THAT DID NOT CHANGE KEEPS ITS HASHES: its row hash and
-- signature are taken from the base build's working row of the finding with the same finding hash (sidata.FindingHash: every
-- column of the row, the joined ones included) -- only when the base was built by THIS build (@fp), the hashes of both collections
-- are current (@RowCarry, checked by the caller), and the finding's context in this collection (its report complete, its
-- lifecycle-risk mark, the evidence folded onto it: CtxHash) is the one the base build hashed. Every other finding is hashed below.
DECLARE @nCarriedRows BIGINT = 0, @rcBid UNIQUEIDENTIFIER = NULL;
IF CONVERT(bit, ISNULL(NULLIF(@RowCarry, N''), N'0')) = 1 AND @forceAll = 0 AND @sampleAll = 0
    SET @rcBid = (SELECT BuildId FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @b AND Fingerprint = @fp AND Life = @life);
IF @rcBid IS NOT NULL
BEGIN
    INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, AssetKey, SigHash, RowHash, CtxHash)
    SELECT @bid, f.FindingId, LEFT(o.OwnerKey, 450), k.FKey, f.AssetKey, brs.SigHash, brs.RowHash, cx.CtxHash
    FROM sidata.Finding AS f
{APPLY}
    JOIN sidata.FindingHash AS h ON h.CollectionId = @c AND h.FindingId = f.FindingId
    CROSS APPLY (SELECT MIN(bh.FindingId) AS BId FROM sidata.FindingHash AS bh WHERE bh.CollectionId = @b AND bh.FindingHash = h.FindingHash) AS bp
    JOIN sidata.RemediationTaskRowStage AS brs ON brs.BuildId = @rcBid AND brs.FindingId = bp.BId
    LEFT JOIN #feh AS feh ON feh.CanonicalKey = f.RaFindingKey
    CROSS APPLY (SELECT {CTXHASH} AS CtxHash) AS cx
    WHERE f.CollectionId = @c AND f.RaFindingKey IS NOT NULL AND sp.P > 1 AND brs.CtxHash = cx.CtxHash;
    SET @nCarriedRows = @@ROWCOUNT;
END
-- (and its signature, worked out ONCE here -- the build, the signatures and the software units read it from here)
{HASHNARROW}INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, AssetKey, SigHash, RowHash, CtxHash)
SELECT @bid, f.FindingId, LEFT(o.OwnerKey, 450), k.FKey, f.AssetKey, sg.SigHash, {ROWHASH}, {CTXHASH}
FROM sidata.Finding AS f{DOCJOIN}
{APPLY}
CROSS APPLY (SELECT CONVERT(binary(32), {SIG}) AS SigHash) AS sg
LEFT JOIN #feh AS feh ON feh.CanonicalKey = f.RaFindingKey
WHERE f.CollectionId = @c AND f.RaFindingKey IS NOT NULL AND sp.P > 1
  AND (@nCarriedRows = 0 OR NOT EXISTS (SELECT 1 FROM sidata.RemediationTaskRowStage AS rx WHERE rx.BuildId = @bid AND rx.FindingId = f.FindingId));
{DOCCOUNT}
DROP TABLE #feh;
SET @ph = @ph + CONCAT(N'rows=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
-- the CIs: the build's own list (this collection's findings, the base's tasks, what this collection already has)
CREATE TABLE #ow (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, H BINARY(32) NULL, Ok BIT NOT NULL DEFAULT 0, Smp BIT NOT NULL DEFAULT 0);
INSERT #ow (OwnerKey) SELECT x.OwnerKey FROM (SELECT OwnerKey FROM sidata.RemediationTaskRowStage WHERE BuildId = @bid UNION SELECT OwnerKey FROM sidata.RemediationTask WHERE CollectionId = @b
                                              UNION SELECT OwnerKey FROM sidata.RemediationTask WHERE CollectionId = @c
                                              UNION SELECT OwnerKey FROM sidata.RemediationTaskFinding WHERE CollectionId = @c) AS x;
SET @ph = @ph + CONCAT(N'owners=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
-- each CI's parts, each an order-free SHA-256: R its rows, S its lifecycle rows, C its CI row, A its assets' departments,
-- D its devices' evidence, F the findings folded on it
CREATE TABLE #pc (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL, Part CHAR(1) NOT NULL, H BINARY(32) NULL);
INSERT #pc (OwnerKey, Part, H)
SELECT MAX(rs.OwnerKey), 'R', HASHBYTES('SHA2_256', STRING_AGG(CONVERT(varchar(max), CONVERT(varchar(64), rs.RowHash, 2)), '') WITHIN GROUP (ORDER BY rs.RowHash))
FROM sidata.RemediationTaskRowStage AS rs WHERE rs.BuildId = @bid GROUP BY rs.OwnerKey;
SET @ph = @ph + CONCAT(N'rowparts=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
INSERT #pc (OwnerKey, Part, H)
SELECT MAX(q.OwnerKey), 'S', HASHBYTES('SHA2_256', STRING_AGG(CONVERT(varchar(max), CONVERT(varchar(64), q.P, 2)), '') WITHIN GROUP (ORDER BY q.P))
FROM (SELECT st.OwnerKey, HASHBYTES('SHA2_256', CONCAT({ST_FK}, NCHAR(31), {ST_STATE}, NCHAR(31), {ST_REASON}, NCHAR(31), {ST_DUE})) AS P
      -- only the lifecycle rows the build reads: the keys of this collection's findings (their due date, the closes) and the
      -- keys of the base's links (whether they closed; the context of a carried task) -- never every closed key kept for the retention
      FROM (SELECT rs.OwnerKey, rs.FindingKey FROM sidata.RemediationTaskRowStage AS rs WHERE rs.BuildId = @bid
            UNION SELECT bl.OwnerKey, bl.FindingKey FROM sidata.RemediationTaskFinding AS bl WHERE bl.CollectionId = @b) AS kk
      JOIN sidata.CiFindingState AS st ON st.OwnerKey = kk.OwnerKey AND st.FindingKey = kk.FindingKey) AS q
GROUP BY q.OwnerKey;
SET @ph = @ph + CONCAT(N'lifecycle=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
INSERT #pc (OwnerKey, Part, H)
SELECT ow.OwnerKey, 'C', HASHBYTES('SHA2_256', CONCAT(N'', {CI_COLS}, CASE WHEN ra.CiId IS NULL THEN N'' ELSE CONCAT(NCHAR(31), N'retired-asset:', ra.CiId) END))
FROM #ow AS ow LEFT JOIN sidata.Ci AS c ON ow.OwnerKey NOT LIKE N'asset:%' AND c.CiId = LEFT(ow.OwnerKey, 64)
-- #1625 an asset key's part names the retired CI that holds its asset (the build reads it): a CI retired later builds that owner again
{RETIRED_ASSET_OW};
SET @ph = @ph + CONCAT(N'ci=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
INSERT #pc (OwnerKey, Part, H)
SELECT MAX(q.OwnerKey), 'A', HASHBYTES('SHA2_256', STRING_AGG(CONVERT(varchar(max), CONVERT(varchar(64), q.P, 2)), '') WITHIN GROUP (ORDER BY q.P))
FROM (SELECT DISTINCT d0.OwnerKey, HASHBYTES('SHA2_256', CONCAT({RS_ASSET}, NCHAR(31), {AD_DEPT})) AS P
      FROM (SELECT DISTINCT rs.OwnerKey, rs.AssetKey FROM sidata.RemediationTaskRowStage AS rs WHERE rs.BuildId = @bid) AS d0 LEFT JOIN sidata.Asset AS ad ON ad.AssetKey = d0.AssetKey) AS q

GROUP BY q.OwnerKey;
SET @ph = @ph + CONCAT(N'assets=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
-- the devices: the CI's Defender devices (CiLink), or the device of an 'asset:' owner; each one's evidence state, its content
-- (only when the evidence write recorded it in that same run -- else never equal), and its run when it holds a bundled copy
INSERT #pc (OwnerKey, Part, H)
SELECT MAX(q.OwnerKey), 'D', HASHBYTES('SHA2_256', STRING_AGG(CONVERT(varchar(max), CONVERT(varchar(64), q.P, 2)), '') WITHIN GROUP (ORDER BY q.P))
FROM (SELECT d.OwnerKey, HASHBYTES('SHA2_256', CONCAT(d.Dev, NCHAR(31), ISNULL(s.State, N'none'), NCHAR(31),
             CASE WHEN s.DeviceId IS NULL THEN N'' WHEN s.HashAt = s.CollectionTime THEN ISNULL(CONVERT(varchar(64), s.ContentHash, 2), N'-') ELSE CONVERT(nvarchar(36), NEWID()) END, NCHAR(31),
             CASE WHEN s.DeviceId IS NOT NULL AND ISNULL(s.HasBundled, 1) = 1 THEN CONVERT(varchar(40), s.CollectionTime, 126) ELSE N'' END)) AS P
      FROM (SELECT DISTINCT ow.OwnerKey, LEFT(LOWER(LTRIM(RTRIM(l.NativeId))), 64) AS Dev FROM #ow AS ow JOIN sidata.CiLink AS l ON l.CiId = ow.OwnerKey AND l.Provider = N'mde'
            UNION SELECT ow.OwnerKey, LEFT(LOWER(SUBSTRING(ow.OwnerKey, 7, 450)), 64) FROM #ow AS ow WHERE ow.OwnerKey LIKE N'asset:%') AS d
      LEFT JOIN sidata.SoftwareEvidenceDevice AS s ON s.DeviceId = d.Dev) AS q
GROUP BY q.OwnerKey;
SET @ph = @ph + CONCAT(N'devices=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
INSERT #pc (OwnerKey, Part, H)
SELECT MAX(q.OwnerKey), 'F', HASHBYTES('SHA2_256', STRING_AGG(CONVERT(varchar(max), CONVERT(varchar(64), q.P, 2)), '') WITHIN GROUP (ORDER BY q.P))
FROM (SELECT LEFT(e.OwnKey, CASE WHEN CHARINDEX(N'|', e.OwnKey) > 1 THEN CHARINDEX(N'|', e.OwnKey) - 1 ELSE 0 END) AS OwnerKey,
             HASHBYTES('SHA2_256', CONCAT({FE_OWN}, NCHAR(31), {FE_CAN}, NCHAR(31), {FE_REP}, NCHAR(31), {FE_TITLE}, NCHAR(31), {FE_CONF})) AS P
      FROM sidata.FindingEvidence AS e WHERE e.CollectionId = @c AND CHARINDEX(N'|', e.OwnKey) > 1) AS q
GROUP BY q.OwnerKey;
SET @ph = @ph + CONCAT(N'folded=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
CREATE CLUSTERED INDEX CX_pc ON #pc (OwnerKey);
UPDATE ow SET H = HASHBYTES('SHA2_256', ISNULL((SELECT STRING_AGG(CONVERT(varchar(max), CONCAT(pc.Part, ISNULL(CONVERT(varchar(64), pc.H, 2), N'-'))), '|') WITHIN GROUP (ORDER BY pc.Part, pc.H)
                                               FROM #pc AS pc WHERE pc.OwnerKey = ow.OwnerKey), ''))
FROM #ow AS ow;
SET @ph = @ph + CONCAT(N'combine=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
-- the whole build from changes, or why not
DECLARE @why NVARCHAR(200) = NULL;
IF @forceAll = 1 SET @why = N'every CI is built this run (asked for)';
ELSE IF @b IS NULL SET @why = N'there is no previous build';
ELSE IF NOT EXISTS (SELECT 1 FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @b) SET @why = N'the previous build was a full build';
ELSE IF EXISTS (SELECT 1 FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @b AND Fingerprint <> @fp) SET @why = N'what the build produces changed (an update, the field map, the value maps or a setting)';
ELSE IF EXISTS (SELECT 1 FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @b AND Life <> @life) SET @why = N'the lifecycle marker of the collection changed';
ELSE IF EXISTS (SELECT 1 FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @b AND Differences > 0) SET @why = N'the previous build found a difference in its check';
-- the build that wrote the base: its working rows (each finding's content) are kept until the next build has read them
DECLARE @bbid UNIQUEIDENTIFIER = (SELECT BuildId FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @b);
IF @why IS NULL AND @bbid IS NULL SET @why = N'the previous build kept no working rows';
IF @why IS NULL
BEGIN
    -- (#1671) IN SETS, each table read a fixed number of times: the CIs that can be carried, then the CIs among them with a link that
    -- does not find its finding row again, then the mark. As ONE statement the working set of all links was read again from its first
    -- row for EVERY link (two large installs: 9 million rows for each of 100,000 links and more, over a day). HASH / MERGE only: a
    -- nested loop over these tables is never chosen, whatever the database expects. The database's statistics do not know this build's
    -- rows yet (they are made later, in the background), so those rows go into a temporary table first: its own are made at once
    IF OBJECT_ID('tempdb..#ca') IS NOT NULL DROP TABLE #ca;
    IF OBJECT_ID('tempdb..#lo') IS NOT NULL DROP TABLE #lo;
    IF OBJECT_ID('tempdb..#rn') IS NOT NULL DROP TABLE #rn;
    IF OBJECT_ID('tempdb..#rk') IS NOT NULL DROP TABLE #rk;
    CREATE TABLE #ca (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
    CREATE TABLE #lo (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
    -- this build's rows of the CIs that can be carried
    CREATE TABLE #rn (RowHash BINARY(32) NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL);
    -- the base's finding rows whose content this collection has again, with the CI and key it stands on now (one row per finding as
    -- a rule); the index comes after the rows, so its statistics are those of all of them
    CREATE TABLE #rk (FindingId BIGINT NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL);
    INSERT #ca (OwnerKey) SELECT ow.OwnerKey FROM #ow AS ow JOIN sidata.RemediationTaskCiInput AS bi ON bi.CollectionId = @b AND bi.OwnerKey = ow.OwnerKey
    WHERE bi.InputHash = ow.H AND (bi.Stable = 1 OR bi.Stable IS NULL)
    OPTION (HASH JOIN, MERGE JOIN, RECOMPILE);
    INSERT #rn WITH (TABLOCK) (RowHash, FindingKey, OwnerKey)
    SELECT x.RowHash, x.FindingKey, x.OwnerKey FROM sidata.RemediationTaskRowStage AS x JOIN #ca AS ca ON ca.OwnerKey = x.OwnerKey
    WHERE x.BuildId = @bid
    OPTION (HASH JOIN, MERGE JOIN, RECOMPILE);
    INSERT #rk WITH (TABLOCK) (FindingId, FindingKey, OwnerKey)
    SELECT brs.FindingId, rs.FindingKey, rs.OwnerKey
    FROM sidata.RemediationTaskRowStage AS brs
    JOIN (SELECT DISTINCT x.RowHash, x.FindingKey, x.OwnerKey FROM #rn AS x) AS rs ON rs.RowHash = brs.RowHash
    WHERE brs.BuildId = @bbid
    OPTION (HASH JOIN, MERGE JOIN, RECOMPILE);
    DROP TABLE #rn;
    CREATE CLUSTERED INDEX CX_rk ON #rk (FindingId);
    -- every link of the base worked out from its collection finds its finding row again (it always does when the rows are equal)
    INSERT #lo (OwnerKey)
    SELECT DISTINCT bl.OwnerKey
    FROM sidata.RemediationTaskFinding AS bl JOIN #ca AS ca ON ca.OwnerKey = bl.OwnerKey
    WHERE bl.CollectionId = @b AND bl.InThisCollection = 1
      AND NOT EXISTS (SELECT 1 FROM sidata.RemediationTaskLinkInput AS li
                      JOIN #rk AS rk ON rk.FindingId = li.FindingId AND rk.FindingKey = li.FindingKey
                      WHERE li.CollectionId = @b AND li.TaskId = bl.TaskId AND li.FindingKey = bl.FindingKey AND rk.OwnerKey = bl.OwnerKey)
    OPTION (HASH JOIN, MERGE JOIN, RECOMPILE);
    UPDATE ow SET Ok = 1 FROM #ow AS ow JOIN #ca AS ca ON ca.OwnerKey = ow.OwnerKey WHERE NOT EXISTS (SELECT 1 FROM #lo AS lo WHERE lo.OwnerKey = ow.OwnerKey);
    DROP TABLE #ca; DROP TABLE #lo; DROP TABLE #rk;
END
SET @ph = @ph + CONCAT(N'links=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
-- #1484 WHETHER THE BASE'S BUILD OF A CI CHANGED NOTHING (Stable), decided here -- lazily, and only for a CI whose inputs did not
-- change: the base's rows against the rows of the build before it (BuildInput.BaseId), exactly, without the per-run fields. A
-- CI that differs (or whose earlier build is not there to compare with) is built, and the answer is kept on the base's inputs.
IF @why IS NULL
BEGIN
    DECLARE @bb INT = (SELECT BaseId FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @b);
    IF OBJECT_ID('tempdb..#lz') IS NOT NULL DROP TABLE #lz;
    IF OBJECT_ID('tempdb..#dd') IS NOT NULL DROP TABLE #dd;
    CREATE TABLE #lz (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
    CREATE TABLE #dd (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL);
    CREATE CLUSTERED INDEX CX_dd ON #dd (OwnerKey);
    INSERT #lz (OwnerKey) SELECT ow.OwnerKey FROM #ow AS ow JOIN sidata.RemediationTaskCiInput AS bi ON bi.CollectionId = @b AND bi.OwnerKey = ow.OwnerKey
    WHERE ow.Ok = 1 AND bi.Stable IS NULL;
    IF @bb IS NULL INSERT #dd (OwnerKey) SELECT OwnerKey FROM #lz;
    ELSE
    BEGIN
{LAZY}
    END
    UPDATE bi SET Stable = CASE WHEN EXISTS (SELECT 1 FROM #dd AS d WHERE d.OwnerKey = bi.OwnerKey) THEN 0 ELSE 1 END
    FROM sidata.RemediationTaskCiInput AS bi JOIN #lz AS z ON z.OwnerKey = bi.OwnerKey WHERE bi.CollectionId = @b;
    UPDATE ow SET Ok = 0 FROM #ow AS ow WHERE EXISTS (SELECT 1 FROM #dd AS d WHERE d.OwnerKey = ow.OwnerKey);
END
SET @ph = @ph + CONCAT(N'stable=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
-- THE CHECK, ON DEMAND ONLY (@CheckAll = 1: diagnosis, the tests): every carriable CI built in full and compared with its carry.
-- 3.1.66 (owner 2026-12-01 "i propose these chk go out"): a run checks none -- the rotating seventh + random 10 % are gone
UPDATE #ow SET Smp = 1 WHERE Ok = 1 AND @sampleAll = 1;
DELETE FROM sidata.RemediationTaskCiInput WHERE CollectionId = @c;
INSERT sidata.RemediationTaskCiInput (CollectionId, OwnerKey, InputHash, Dirty, Sample)
SELECT @c, OwnerKey, H, CASE WHEN Ok = 1 AND Smp = 0 THEN 0 ELSE 1 END, Smp FROM #ow;
SET @ph = @ph + CONCAT(N'decide=', CASE WHEN DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) < 0 THEN 0 ELSE DATEDIFF(millisecond, @pt, SYSUTCDATETIME()) END, N';'); SET @pt = SYSUTCDATETIME();
SELECT COUNT(*) AS Owners, ISNULL(SUM(CASE WHEN Ok = 1 AND Smp = 0 THEN 1 ELSE 0 END), 0) AS Carry, ISNULL(SUM(CONVERT(int, Smp)), 0) AS Sampled, @why AS Why, @life AS Life, @ph AS Phases, @nRows AS FindingRows, @nCarriedRows AS CarriedRows, @nDocRows AS DocRows FROM #ow;
DROP TABLE #pc; DROP TABLE #ow; DROP TABLE #rep;
IF OBJECT_ID('tempdb..#lz') IS NOT NULL DROP TABLE #lz;
IF OBJECT_ID('tempdb..#dd') IS NOT NULL DROP TABLE #dd;
'@
    if ($Narrow) {
        $text = $text.Replace('{HASHNARROW}', @'
-- (#1821) every finding that needs no document: from the narrow findings
INSERT sidata.RemediationTaskRowStage (BuildId, FindingId, OwnerKey, FindingKey, AssetKey, SigHash, RowHash, CtxHash)
SELECT @bid, f.FindingId, LEFT(o.OwnerKey, 450), k.FKey, f.AssetKey, sg.SigHash, {ROWHASH_N}, {CTXHASH_N}
FROM sidata.FindingNarrow AS f
{APPLY}
CROSS APPLY (SELECT CONVERT(binary(32), {SIG_N}) AS SigHash) AS sg
LEFT JOIN #feh AS feh ON feh.CanonicalKey = f.RaFindingKey
WHERE f.CollectionId = @c AND f.RaFindingKey IS NOT NULL AND sp.P > 1 AND CASE WHEN {NEEDSDOC_F} THEN 1 ELSE 0 END = 0
  AND (@nCarriedRows = 0 OR NOT EXISTS (SELECT 1 FROM sidata.RemediationTaskRowStage AS rx WHERE rx.BuildId = @bid AND rx.FindingId = f.FindingId));
SET @nRows = @@ROWCOUNT;
-- (#1821) and the ones whose lists do not fit their column: from the finding itself, as without the narrow findings

'@)
        $text = $text.Replace('{DOCJOIN}', "`nJOIN sidata.FindingNarrow AS nd ON nd.CollectionId = f.CollectionId AND nd.FindingId = f.FindingId AND " + (Get-SIRemediationTaskNeedsDocSql -Alias 'nd'))
        $text = $text.Replace('{DOCCOUNT}', 'SET @nDocRows = @@ROWCOUNT; SET @nRows = @nRows + @nDocRows + @nCarriedRows;')
        $text = $text.Replace('{ROWHASH_N}', (Get-SIRemediationTaskRowHashSql -Fields $Fields -Narrow)).Replace('{CTXHASH_N}', (Get-SIRemediationTaskCtxHashSql -Fields $Fields -Narrow)).Replace('{SIG_N}', (Get-SIRemediationTaskSigExpr -Fields $Fields -Narrow)).Replace('{NEEDSDOC_F}', (Get-SIRemediationTaskNeedsDocSql))
    } else { $text = $text.Replace('{HASHNARROW}', '').Replace('{DOCJOIN}', '').Replace('{DOCCOUNT}', 'SET @nRows = @@ROWCOUNT + @nCarriedRows;') }
    $ciCols = New-Object System.Collections.Generic.List[string]
    foreach ($c in 'CiId', 'Lifecycle', 'Owner', 'Department', 'CmdbId', 'AssetType', 'OsName', 'OsVersion', 'IpAddress', 'Environment', 'CmdbEnvironment', 'ServiceEnvironment') { $ciCols.Add((& $s ('c.' + $c))) }
    $ciCols.Add((Get-SIRemediationTaskValueSql -Expr 'c.InternetExposed' -Type 'i'))
    $text = $text.Replace('{CI_COLS}', ($ciCols -join ', NCHAR(31), ')).Replace('{RETIRED_ASSET_OW}', (Get-SIDataRetiredAssetApplySql -Owner 'ow.OwnerKey' -Alias 'ra').Trim())
    $text = $text.Replace('{ST_FK}', (& $s 'st.FindingKey')).Replace('{ST_STATE}', (& $s 'st.State')).Replace('{ST_REASON}', (& $s 'st.CloseReason')).Replace('{ST_DUE}', (Get-SIRemediationTaskValueSql -Expr 'st.DueAt' -Type 'd'))
    $text = $text.Replace('{RS_ASSET}', (& $s 'd0.AssetKey')).Replace('{AD_DEPT}', (Get-SIRemediationTaskValueSql -Expr 'ad.DepartmentId' -Type 'i'))
    $text = $text.Replace('{FE_OWN}', (& $s 'e.OwnKey')).Replace('{FE_CAN}', (& $s 'e.CanonicalKey')).Replace('{FE_REP}', (& $s 'e.ReportName')).Replace('{FE_TITLE}', (& $s 'e.Title')).Replace('{FE_CONF}', (& $s 'e.ConfigurationId'))
    $lazy = Get-SIRemediationTaskDiffSql -Owners '#lz' -TaskA 'sidata.RemediationTask|{0}.CollectionId = @b' -TaskB 'sidata.RemediationTask|{0}.CollectionId = @bb' `
        -LinkA 'sidata.RemediationTaskFinding|{0}.CollectionId = @b' -LinkB 'sidata.RemediationTaskFinding|{0}.CollectionId = @bb' -Loose
    $text = $text.Replace('{LAZY}', $lazy)
    $text = $text.Replace('{FEH}', (Get-SIRemediationTaskEvidenceHashSql))
    $text = $text.Replace('{CTXHASH}', (Get-SIRemediationTaskCtxHashSql -Fields $Fields))
    $text.Replace('{ROWHASH}', (Get-SIRemediationTaskRowHashSql -Fields $Fields)).Replace('{APPLY}', (Get-SIRemediationTaskKeyApplySql)).Replace('{SIG}', (Get-SIRemediationTaskSigExpr -Fields $Fields))
}

function Test-SIRemediationTaskNarrow {
    <# #1821 $true when the inputs may read this run's narrow findings of collection -CollectionId: this run filled them whole
       (Test-SIDataFindingNarrowReady -- never a fill of its own) AND they still have exactly the collection's rows (the fold of
       this step can move a finding out after the fill). Anything else, or a read that fails = $false: the findings themselves,
       as before. Never throws. #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [scriptblock]$Log = { param($l, $m) })
    try {
        if (-not (Get-Command -Name Test-SIDataFindingNarrowReady -ErrorAction SilentlyContinue) -or -not (Test-SIDataFindingNarrowReady -CollectionId $CollectionId)) { return $false }
        $same = [string](& $Invoke 'SET NOCOUNT ON; SELECT CASE WHEN (SELECT COUNT_BIG(*) FROM sidata.FindingNarrow WHERE CollectionId = CONVERT(int, @CollectionId)) = (SELECT COUNT_BIG(*) FROM sidata.Finding WHERE CollectionId = CONVERT(int, @CollectionId)) THEN 1 ELSE 0 END;' @{ CollectionId = [string]$CollectionId } 'scalar')
        if ($same -eq '1') { return $true }
        & $Log 'INFO' 'remediation tasks: findings were moved after this run''s narrow findings were made -- the findings themselves are read'
    } catch { & $Log 'INFO' ('remediation tasks: whether the narrow findings can be read is not known ({0}) -- the findings themselves are read' -f $_.Exception.Message) }
    $false
}

function Get-SIRemediationTaskChangeParts {
    <#
        PURE. The parts of the build (Get-SIRemediationTaskBuildSql) that make it a build from changes (-On); without -On every
        part is the full build's own text (CH_WK its range line, CH_WKWC #wk, CH_FSIG the signature expression) and the statement
        is the full build, as before. With -On: the ranges hold only the CIs built this run (the carried ones are taken out of the
        list); the CIs of the check are built AND projected from the base, and compared exactly after their write; the carried CIs
        are copied from the base ONCE for the whole collection, one statement per table, after the last range (the collection is
        not marked yet, so nothing reads it half-copied); whether a built CI changed nothing is decided by the next build.
    #>
    param([switch]$On)
    $wkFull = '    INSERT #wk (OwnerKey) SELECT OwnerKey FROM #w WHERE Rn >= @lo AND Rn < @lo + @take;'
    if (-not $On) {
        return [ordered]@{ CH_FO = ''; CH_W = ''; CH_DECL = ''; CH_WK = $wkFull; CH_PRE = ''; CH_DEL = ''; CH_INS = ''; CH_WKWC = '#wk'; CH_POST = ''; CH_END = ''; CH_SEL = ''; CH_FSIG = '{SIG}' }
    }
    $tc = @(Get-SIRemediationTaskOutColumns -Table Task); $lc = @(Get-SIRemediationTaskOutColumns -Table Link)
    $tNames = ($tc | ForEach-Object { $_.Name }) -join ', '; $lNames = ($lc | ForEach-Object { $_.Name }) -join ', '
    $tExpr = ($tc | ForEach-Object { switch ($_.Name) { 'CollectionId' { '@c' } 'LastSeen' { 'CASE WHEN t.InThisCollection = 1 THEN @ct ELSE t.LastSeen END' } default { 't.' + $_ } } }) -join ', '
    $lExpr = ($lc | ForEach-Object { switch ($_.Name) { 'CollectionId' { '@c' } 'FindingId' { 'CASE WHEN l.InThisCollection = 1 THEN rm.FindingId END' } default { 'l.' + $_ } } }) -join ', '
    $keepT = "(t.State = N'open' OR t.ClosedAt >= DATEADD(day, -@keep, @ct))"
    $chT = Get-SIRemediationTaskChannelSql -Kind 't.Kind'
    $sel = ', @nCarried AS Carried, @nBuilt AS Built, @nSampled AS Sampled, @nDiff AS SampleDiff'
    $check = Get-SIRemediationTaskDiffSql -Owners '(SELECT OwnerKey FROM #cp WHERE Carry = 0)' -TaskA 'sidata.RemediationTask|{0}.CollectionId = @c' -TaskB '#pj|1 = 1' `
        -LinkA 'sidata.RemediationTaskFinding|{0}.CollectionId = @c' -LinkB '#pjl|1 = 1'
    $final = 'SELECT @nTasks AS Tasks, @nOpen AS [Open], @nClosed AS Closed, @nNewlyClosed AS NewlyClosed, @nKept AS Kept, @nReopened AS Reopened,' +
             ' (SELECT COUNT(*) FROM sidata.RemediationTaskFinding WHERE CollectionId = @c) AS Links, @nFindings AS Findings, @noTask AS NoTask,' +
             ' @nOwn AS OwnRows, (SELECT COUNT(*) FROM #rep) AS CompleteReports, @states AS LinkStates, @ranges AS WriteRanges, (SELECT COUNT(*) FROM #hold) AS Held, @ph AS BuildPhases, @nHeldLists AS HeldLists' + $sel + ';'
    # the remap of a set of owners' base links: each base link worked out from its collection points at the row of the same
    # content in this collection (the lowest id, as the build picks it)
    $remap = { param([string]$Owners, [string]$Into) @"
    INSERT $Into (TaskId, FindingKey, FindingId)
    SELECT li.TaskId, li.FindingKey, MIN(rs.FindingId)
    FROM $Owners AS ow
    JOIN sidata.RemediationTaskLinkInput AS li ON li.CollectionId = @b AND li.OwnerKey = ow.OwnerKey
    JOIN sidata.RemediationTaskRowStage AS brs ON brs.BuildId = @bbid AND brs.FindingId = li.FindingId
    JOIN sidata.RemediationTaskRowStage AS rs ON rs.BuildId = @bid AND rs.OwnerKey = li.OwnerKey AND rs.FindingKey = li.FindingKey AND rs.RowHash = brs.RowHash
    GROUP BY li.TaskId, li.FindingKey;
"@ }
    $decl = @"
-- #1484 THE BUILD FROM CHANGES: the carried CIs (#wc) are taken out of the range list -- the ranges hold only the CIs built this
-- run; per range the CIs of the check (#cp Carry = 0) with their projection from the base (#pj / #pjl, #rm), the counts of each
-- CI built (#oc) and the CIs whose rows differ (#dd)
CREATE TABLE #wc (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY);
CREATE TABLE #cp (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Carry BIT NOT NULL);
SELECT TOP (0) t.* INTO #pj FROM sidata.RemediationTask AS t;
SELECT TOP (0) l.* INTO #pjl FROM sidata.RemediationTaskFinding AS l;
-- (3.1.63) the projection is probed by its keys: one collection's tasks (TaskId unique, PK_RemediationTask) and their links
-- ((TaskId, FindingKey) unique, PK_RemediationTaskFinding; #rm joins on its own primary key, so never more than one row each)
CREATE UNIQUE CLUSTERED INDEX CX_pj ON #pj (TaskId);
CREATE UNIQUE CLUSTERED INDEX CX_pjl ON #pjl (TaskId, FindingKey);
CREATE TABLE #rm (TaskId BINARY(32) NOT NULL, FindingKey NVARCHAR(256) COLLATE DATABASE_DEFAULT NOT NULL, FindingId BIGINT NULL, PRIMARY KEY (TaskId, FindingKey));
CREATE TABLE #oc (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL PRIMARY KEY, Findings INT NOT NULL, OwnRows INT NOT NULL, NoTask INT NOT NULL, HeldLists INT NOT NULL);
CREATE TABLE #dd (OwnerKey NVARCHAR(450) COLLATE DATABASE_DEFAULT NOT NULL);
DECLARE @nCarried INT = 0, @nBuilt INT = 0, @nSampled INT = 0, @nDiff INT = 0, @fpx BINARY(32) = CONVERT(binary(32), @Fingerprint, 2),
        @diffBefore INT = ISNULL(TRY_CONVERT(int, NULLIF(@PrevDiff, N'')), 0), @tk DATETIME2(3), @msK BIGINT = 0, @msC BIGINT = 0,
        @bbid UNIQUEIDENTIFIER = (SELECT BuildId FROM sidata.RemediationTaskBuildInput WHERE CollectionId = TRY_CONVERT(int, NULLIF(@BaseId, N'')));
-- the finding rows behind this collection's links are written again below (built CIs per range, carried ones with the carry)
DELETE FROM sidata.RemediationTaskLinkInput WHERE CollectionId = @c;
INSERT #wc (OwnerKey) SELECT w.OwnerKey FROM #w AS w
WHERE EXISTS (SELECT 1 FROM sidata.RemediationTaskCiInput AS ci WHERE ci.CollectionId = @c AND ci.OwnerKey = w.OwnerKey AND ci.Dirty = 0);
IF EXISTS (SELECT 1 FROM #wc)
BEGIN
    SELECT w.OwnerKey INTO #wkeep FROM #w AS w WHERE NOT EXISTS (SELECT 1 FROM #wc AS c WHERE c.OwnerKey = w.OwnerKey);
    TRUNCATE TABLE #w;
    INSERT #w (OwnerKey) SELECT k.OwnerKey FROM #wkeep AS k ORDER BY k.OwnerKey;
    DROP TABLE #wkeep;
END
"@
    $wk = @'
    TRUNCATE TABLE #cp; TRUNCATE TABLE #pj; TRUNCATE TABLE #pjl; TRUNCATE TABLE #rm; TRUNCATE TABLE #oc; TRUNCATE TABLE #dd;
    INSERT #wk (OwnerKey) SELECT OwnerKey FROM #w WHERE Rn >= @lo AND Rn < @lo + @take;
    INSERT #cp (OwnerKey, Carry) SELECT wk.OwnerKey, 0 FROM #wk AS wk
    WHERE EXISTS (SELECT 1 FROM sidata.RemediationTaskCiInput AS ci WHERE ci.CollectionId = @c AND ci.OwnerKey = wk.OwnerKey AND ci.Sample = 1);
'@
    $pre = @"
    SET @tk = SYSUTCDATETIME();
    -- #1484 THE CHECK's projection: what a carry would write for each CI of the check of this range (compared after the write)
    IF EXISTS (SELECT 1 FROM #cp)
    BEGIN
$(& $remap '#cp' '#rm')
        INSERT #pj ($tNames)
        SELECT $tExpr
        FROM #cp AS cp JOIN sidata.RemediationTask AS t ON t.CollectionId = @b AND t.OwnerKey = cp.OwnerKey
        WHERE $keepT;
        INSERT #pjl ($lNames)
        SELECT $lExpr
        FROM #pj AS pt JOIN sidata.RemediationTaskFinding AS l ON l.CollectionId = @b AND l.TaskId = pt.TaskId
        LEFT JOIN #rm AS rm ON rm.TaskId = l.TaskId AND rm.FindingKey = l.FindingKey;
    END
    SET @nBuilt = @nBuilt + (SELECT COUNT(*) FROM #wk);
    SET @msK = @msK + DATEDIFF(millisecond, @tk, SYSUTCDATETIME()); SET @tp = DATEADD(millisecond, DATEDIFF(millisecond, @tk, SYSUTCDATETIME()), @tp);
"@
    $del = @'

'@
    $post = @"
    -- (the bookkeeping of the build from changes is timed on its own: never part of the write the range is sized by)
    SET @tk = SYSUTCDATETIME();
    -- #1484 the finding rows behind every link worked out from this collection (what a carry next run points its links at; a CI
    -- whose rows are not here is never carried -- every link must find its row)
    INSERT sidata.RemediationTaskLinkInput (CollectionId, TaskId, FindingKey, FindingId, OwnerKey)
    SELECT @c, x.TaskId, MAX(x.FindingKey), x.FindingId, MAX(x.OwnerKey)
    FROM (SELECT HASHBYTES('SHA2_256', CONCAT(l.OwnerKey, N'|', l.TaskKey)) AS TaskId, l.FindingKey, l.FindingId, l.OwnerKey FROM #l AS l) AS x
    GROUP BY x.TaskId, x.FindingKey, x.FindingId;
    -- the range's CIs recorded: their counts (whether a CI's build changed nothing is decided by the next build, and only for a CI
    -- whose inputs did not change -- Stable stays unknown here; a CI held this run is never Stable)
    INSERT #oc (OwnerKey, Findings, OwnRows, NoTask, HeldLists)
    SELECT w.OwnerKey, ISNULL(a.Fk, 0), ISNULL(a.OwnN, 0), ISNULL(nt.N, 0), ISNULL(hl.N, 0)
    FROM #wk AS w
    LEFT JOIN (SELECT f.OwnerKey, COUNT(DISTINCT f.FindingKey) AS Fk, SUM(CONVERT(int, f.Own)) AS OwnN FROM #f AS f GROUP BY f.OwnerKey) AS a ON a.OwnerKey = w.OwnerKey
    LEFT JOIN (SELECT f.OwnerKey, COUNT(DISTINCT f.FindingKey) AS N FROM #f AS f JOIN #o AS o ON o.OwnerKey = f.OwnerKey AND o.Lc = N'active'
               WHERE f.Exempt = 0 AND NOT EXISTS (SELECT 1 FROM #l AS l WHERE l.OwnerKey = f.OwnerKey AND l.FindingKey = f.FindingKey) GROUP BY f.OwnerKey) AS nt ON nt.OwnerKey = w.OwnerKey
    LEFT JOIN (SELECT ph.OwnerKey, COUNT(*) AS N FROM #d AS dh JOIN #p AS ph ON ph.TaskId = dh.TaskId WHERE dh.HeldLists > 0 AND ph.State = N'open' GROUP BY ph.OwnerKey) AS hl ON hl.OwnerKey = w.OwnerKey;
    UPDATE ci SET Stable = CASE WHEN EXISTS (SELECT 1 FROM #hold AS h WHERE h.OwnerKey = ci.OwnerKey) THEN 0 END,
                  Findings = oc.Findings, OwnRows = oc.OwnRows, NoTask = oc.NoTask, HeldLists = oc.HeldLists
    FROM sidata.RemediationTaskCiInput AS ci JOIN #oc AS oc ON oc.OwnerKey = ci.OwnerKey
    WHERE ci.CollectionId = @c;
    -- THE CHECK: each CI of the check as built, against its carry -- every column, exactly
    IF EXISTS (SELECT 1 FROM #cp)
    BEGIN
$check
        SET @nSampled = @nSampled + (SELECT COUNT(*) FROM #cp WHERE Carry = 0);
        SET @nDiff = @nDiff + (SELECT COUNT(DISTINCT OwnerKey) FROM #dd);
    END
    SET @msK = @msK + DATEDIFF(millisecond, @tk, SYSUTCDATETIME()); SET @tp = DATEADD(millisecond, DATEDIFF(millisecond, @tk, SYSUTCDATETIME()), @tp);
"@
    $end = @"
SET @ph = @ph + CONCAT(N'carry-bookkeeping=', @msK, N';');
-- #1484 the check found a difference: the collection is NOT marked -- the caller builds it again with every CI in full now
IF @nDiff > 0
BEGIN
    SET @ph = @ph + CONCAT(N'check-differences=', @nDiff, N';');
    $final
    RETURN;
END
-- #1484 THE CARRY, once for the whole collection: every carried CI's rows of the base, one statement per table, the per-run fields
-- set exactly as the build sets them (this collection; a task worked out from it seen now; a link worked out from it pointing at
-- the row of the same content in this collection; the closed tasks within the retention); before the mark -- nothing reads the
-- collection before it (a run broken here writes it again, the carried rows of before removed first)
SET @tk = SYSUTCDATETIME();
IF EXISTS (SELECT 1 FROM #wc)
BEGIN
    TRUNCATE TABLE #rm;
$(& $remap '#wc' '#rm')
    DELETE l FROM sidata.RemediationTaskFinding AS l JOIN #wc AS w ON w.OwnerKey = l.OwnerKey WHERE l.CollectionId = @c;
    DELETE t FROM sidata.RemediationTask AS t JOIN #wc AS w ON w.OwnerKey = t.OwnerKey WHERE t.CollectionId = @c;
    DELETE li FROM sidata.RemediationTaskLinkInput AS li JOIN #wc AS w ON w.OwnerKey = li.OwnerKey WHERE li.CollectionId = @c;
    INSERT sidata.RemediationTask ($tNames)
    SELECT $tExpr
    FROM #wc AS w JOIN sidata.RemediationTask AS t ON t.CollectionId = @b AND t.OwnerKey = w.OwnerKey
    WHERE $keepT;
    INSERT sidata.RemediationTaskFinding ($lNames)
    SELECT $lExpr
    FROM sidata.RemediationTask AS t
    JOIN sidata.RemediationTaskFinding AS l ON l.CollectionId = @b AND l.TaskId = t.TaskId
    LEFT JOIN #rm AS rm ON rm.TaskId = l.TaskId AND rm.FindingKey = l.FindingKey
    WHERE t.CollectionId = @c AND EXISTS (SELECT 1 FROM #wc AS w WHERE w.OwnerKey = t.OwnerKey);
    INSERT sidata.RemediationTaskLinkInput (CollectionId, TaskId, FindingKey, FindingId, OwnerKey)
    SELECT DISTINCT @c, li.TaskId, li.FindingKey, rs.FindingId, li.OwnerKey
    FROM #wc AS w JOIN sidata.RemediationTaskLinkInput AS li ON li.CollectionId = @b AND li.OwnerKey = w.OwnerKey
    JOIN sidata.RemediationTaskRowStage AS brs ON brs.BuildId = @bbid AND brs.FindingId = li.FindingId
    JOIN sidata.RemediationTaskRowStage AS rs ON rs.BuildId = @bid AND rs.OwnerKey = li.OwnerKey AND rs.FindingKey = li.FindingKey AND rs.RowHash = brs.RowHash
    WHERE EXISTS (SELECT 1 FROM sidata.RemediationTask AS t WHERE t.CollectionId = @c AND t.TaskId = li.TaskId AND t.InThisCollection = 1);
    -- what the build adds up for a carried CI: its tasks, and its base build's counts (the same: nothing of it changed)
    SELECT @nTasks = @nTasks + COUNT(*), @nOpen = @nOpen + SUM(CASE WHEN t.State = N'open' THEN 1 ELSE 0 END), @nClosed = @nClosed + SUM(CASE WHEN t.State = N'closed' THEN 1 ELSE 0 END),
           @nKept = @nKept + SUM(CASE WHEN t.State = N'open' AND t.InThisCollection = 0 THEN 1 ELSE 0 END)
    FROM sidata.RemediationTask AS t WHERE t.CollectionId = @c AND EXISTS (SELECT 1 FROM #wc AS w WHERE w.OwnerKey = t.OwnerKey) HAVING COUNT(*) > 0;
    SELECT @nFindings = @nFindings + ISNULL(SUM(bi.Findings), 0), @nOwn = @nOwn + ISNULL(SUM(bi.OwnRows), 0), @noTask = @noTask + ISNULL(SUM(bi.NoTask), 0),
           @nHeldLists = @nHeldLists + ISNULL(SUM(bi.HeldLists), 0), @nCarried = @nCarried + COUNT(*)
    FROM #wc AS w JOIN sidata.RemediationTaskCiInput AS bi ON bi.CollectionId = @b AND bi.OwnerKey = w.OwnerKey;
    INSERT #tr (Channel, Opened, ClosedFixed, ClosedOther)
    SELECT $chT, 0, 0, 0 FROM sidata.RemediationTask AS t WHERE t.CollectionId = @c AND EXISTS (SELECT 1 FROM #wc AS w WHERE w.OwnerKey = t.OwnerKey) GROUP BY $chT;
    -- a carried CI: its base's counts; Stable unless the retention took a closed task of it
    UPDATE ci SET Stable = CASE WHEN EXISTS (SELECT 1 FROM sidata.RemediationTask AS bt WHERE bt.CollectionId = @b AND bt.OwnerKey = ci.OwnerKey
                                                                                       AND NOT (bt.State = N'open' OR bt.ClosedAt >= DATEADD(day, -@keep, @ct))) THEN 0 ELSE 1 END,
                  Findings = bi.Findings, OwnRows = bi.OwnRows, NoTask = bi.NoTask, HeldLists = bi.HeldLists
    FROM sidata.RemediationTaskCiInput AS ci JOIN #wc AS w ON w.OwnerKey = ci.OwnerKey
    JOIN sidata.RemediationTaskCiInput AS bi ON bi.CollectionId = @b AND bi.OwnerKey = ci.OwnerKey
    WHERE ci.CollectionId = @c;
END
SET @msC = DATEDIFF(millisecond, @tk, SYSUTCDATETIME());
SET @ph = @ph + CONCAT(N'carry=', CASE WHEN @msC < 0 THEN 0 ELSE @msC END, N';');
DELETE FROM sidata.RemediationTaskBuildInput WHERE CollectionId = @c;
INSERT sidata.RemediationTaskBuildInput (CollectionId, Fingerprint, BaseId, BuildId, Life, Carried, Built, Sampled, Differences, Why)
VALUES (@c, @fpx, @b, @bid, @life, @nCarried, @nBuilt, @nSampled, @diffBefore, NULLIF(@Why, N''));
"@
    [ordered]@{
        CH_FO   = (Get-SIRemediationTaskDirtySql -Collection '@c')
        CH_W    = "`n                                             UNION SELECT OwnerKey FROM sidata.RemediationTaskCiInput WHERE CollectionId = @c"
        CH_DECL = $decl; CH_WK = $wk; CH_PRE = $pre; CH_DEL = $del; CH_INS = ''
        CH_WKWC = '#wk'
        CH_POST = $post; CH_END = $end; CH_SEL = $sel
        CH_FSIG = '{SIG}'
    }
}

function Get-SIRemediationTaskChangeRetentionSql {
    <# One batch (@Take rows) of the change inputs of collections OLDER than the base (@KeepFrom) or no longer stored, and the
       working rows a build left behind (a day old, never this build's @BuildId). Answers the rows removed. #>
    @'
SET NOCOUNT ON;
DECLARE @t DATETIME2(3) = (SELECT CollectionTime FROM sidata.Collection WHERE CollectionId = CONVERT(int, @KeepFrom));
DECLARE @n INT = 0;
-- (the working rows of a build no kept collection names -- a build that ended without its mark, or one whose collection left; the
-- build lock is held: no other build runs)
-- (speed lane D2) each batch removes the rows of ONE such build, found by its key: the build ids are walked by seeks (a handful of
-- builds -- the base's, this one's, and any a broken build left), never a scan of the whole table from its start per batch. The
-- rows removed in the end are exactly the same: every row of every build that is neither this one nor named by a kept input.
DECLARE @me UNIQUEIDENTIFIER = CONVERT(uniqueidentifier, @BuildId), @kb UNIQUEIDENTIFIER = NULL, @nb UNIQUEIDENTIFIER, @gone UNIQUEIDENTIFIER = NULL;
WHILE @gone IS NULL
BEGIN
    SET @nb = NULL;
    IF @kb IS NULL SELECT TOP (1) @nb = rs.BuildId FROM sidata.RemediationTaskRowStage AS rs ORDER BY rs.BuildId;
    ELSE SELECT TOP (1) @nb = rs.BuildId FROM sidata.RemediationTaskRowStage AS rs WHERE rs.BuildId > @kb ORDER BY rs.BuildId;
    IF @nb IS NULL BREAK;
    IF @nb <> @me AND NOT EXISTS (SELECT 1 FROM sidata.RemediationTaskBuildInput AS bi WHERE bi.BuildId = @nb) SET @gone = @nb;
    SET @kb = @nb;
END
IF @gone IS NOT NULL
BEGIN
    DELETE TOP (CONVERT(int, @Take)) FROM sidata.RemediationTaskRowStage WHERE BuildId = @gone;
    SET @n = @@ROWCOUNT;
END
IF @n = 0 AND @t IS NOT NULL
BEGIN
    -- (the same: the collections whose inputs go are found by seeks on the leading CollectionId, then removed by key)
    DECLARE @kc INT = NULL, @nc INT, @gc INT = NULL;
    WHILE @gc IS NULL
    BEGIN
        SET @nc = NULL;
        IF @kc IS NULL SELECT TOP (1) @nc = li.CollectionId FROM sidata.RemediationTaskLinkInput AS li ORDER BY li.CollectionId;
        ELSE SELECT TOP (1) @nc = li.CollectionId FROM sidata.RemediationTaskLinkInput AS li WHERE li.CollectionId > @kc ORDER BY li.CollectionId;
        IF @nc IS NULL BREAK;
        IF NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = @nc AND c.CollectionTime >= @t) SET @gc = @nc;
        SET @kc = @nc;
    END
    IF @gc IS NOT NULL
    BEGIN
        DELETE TOP (CONVERT(int, @Take)) FROM sidata.RemediationTaskLinkInput WHERE CollectionId = @gc;
        SET @n = @@ROWCOUNT;
    END
    IF @n = 0
    BEGIN
        SELECT @kc = NULL, @gc = NULL;
        WHILE @gc IS NULL
        BEGIN
            SET @nc = NULL;
            IF @kc IS NULL SELECT TOP (1) @nc = ci.CollectionId FROM sidata.RemediationTaskCiInput AS ci ORDER BY ci.CollectionId;
            ELSE SELECT TOP (1) @nc = ci.CollectionId FROM sidata.RemediationTaskCiInput AS ci WHERE ci.CollectionId > @kc ORDER BY ci.CollectionId;
            IF @nc IS NULL BREAK;
            IF NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = @nc AND c.CollectionTime >= @t) SET @gc = @nc;
            SET @kc = @nc;
        END
        IF @gc IS NOT NULL
        BEGIN
            DELETE TOP (CONVERT(int, @Take)) FROM sidata.RemediationTaskCiInput WHERE CollectionId = @gc;
            SET @n = @@ROWCOUNT;
        END
    END
    IF @n = 0
    BEGIN
        DELETE bi FROM sidata.RemediationTaskBuildInput AS bi
        WHERE NOT EXISTS (SELECT 1 FROM sidata.Collection AS c WHERE c.CollectionId = bi.CollectionId AND c.CollectionTime >= @t);
        SET @n = @@ROWCOUNT;
    END
END
SELECT @n;
'@
}

function Get-SIRemediationTaskFingerprint {
    <# The build's fingerprint (hex SHA-256): its statements, the code files that decide what it produces, the field map, the
       value maps, the fold rules and the settings. Equal = the build produces the same from the same inputs; anything that
       cannot be read in full gives a fingerprint that never matches (every CI built). #>
    param([Parameter(Mandatory)][string[]]$Fields, $Map, $ValueMaps, $Equivalence, [int]$KeepDays, [int]$MinAssets)
    $sb = New-Object System.Text.StringBuilder
    try {
        foreach ($t in @((Get-SIRemediationTaskBuildSql -Fields $Fields -Changes), (Get-SIRemediationTaskSigSql -Fields $Fields -Changes), (Get-SIRemediationTaskSoftwareSql -Changes),
                         (Get-SIRemediationTaskInputSql -Fields $Fields))) { [void]$sb.Append($t).Append([char]30) }
        $root = $script:SIRemTaskRoot
        foreach ($f in @((Join-Path $PSScriptRoot 'SI-DataRemediationTask.ps1'), (Join-Path $PSScriptRoot 'SI-DataRemediationTaskReports.sql'), (Join-Path $PSScriptRoot 'SI-DataFindingFold.ps1'),
                         ([IO.Path]::Combine($root, '_shared', 'SI-SoftwareEvidence.ps1')), ([IO.Path]::Combine($root, 'data-model', 'SI-FindingFieldMapper.ps1')))) {
            if ([IO.File]::Exists($f)) { [void]$sb.Append(([IO.File]::ReadAllText($f)).Replace("`r`n", "`n")) } else { [void]$sb.Append('missing:' + [IO.Path]::GetFileName($f)) }
            [void]$sb.Append([char]30)
        }
        foreach ($o in @($Map, $ValueMaps, $Equivalence)) { if ($null -eq $o) { [void]$sb.Append('-') } else { [void]$sb.Append((ConvertTo-Json -InputObject $o -Depth 40 -Compress)) }; [void]$sb.Append([char]30) }
        [void]$sb.Append(($Fields -join ',')).Append([char]30).Append([string]$KeepDays).Append([char]30).Append([string]$MinAssets)
    } catch { [void]$sb.Append([guid]::NewGuid().ToString()) }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $h = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sb.ToString())) } finally { $sha.Dispose() }
    -join @($h | ForEach-Object { $_.ToString('x2') })
}

function Get-SIRemediationTaskWarningText {
    <# PURE. The run's WARNING (the fix request) when the check of the build from changes found a difference: counts only. #>
    param($Result)
    if ($null -eq $Result) { return $null }
    $p = $Result.PSObject.Properties['CheckDifferences']
    if ($null -eq $p -or [int]$p.Value -le 0) { return $null }
    ('remediation tasks: the check of the build from changes found {0} CI(s) whose carried tasks differ from a full build -- the collection was built again with every CI in full before it was marked (what is shown and sent is the full build), and the next run builds in full again' -f [int]$p.Value)
}
#endregion

function Get-SIRemediationTaskLockSql {
    <# The build lock: one build of the tasks at a time across every data sync (sp_getapplock, exclusive, owned by the session of
       a connection held open for the whole build). -Part take (answers sp_getapplock's result; < 0 = held by another build) |
       release. #>
    param([Parameter(Mandatory)][ValidateSet('take', 'release')][string]$Part)
    if ($Part -eq 'take') { return "SET NOCOUNT ON; DECLARE @l int; EXEC @l = sp_getapplock @Resource = N'si-remediation-task-build', @LockMode = N'Exclusive', @LockOwner = N'Session', @LockTimeout = 0; SELECT @l;" }
    "SET NOCOUNT ON; IF APPLOCK_MODE(N'public', N'si-remediation-task-build', N'Session') <> N'NoLock' EXEC sp_releaseapplock @Resource = N'si-remediation-task-build', @LockOwner = N'Session'; SELECT 1;"
}

function Invoke-SIRemediationTaskFold {
    <#
        #1364 the meaning rules (fold) applied to the collection first (idempotent; the findings per CI did the same): a finding that
        is evidence on another of its CI gives no task of its own. 2026-12-04 (datasync speed batch A, review 2): with BOTH switches on
        (-OneModel given and not 'off' -- an empty one counts as not on -- AND -ChangedSet on; shadow = the fold of before, round 2) a collection folded already under these rules (its mark) is not folded
        again (Invoke-SIDataFindingFoldOnce); otherwise -- either switch off, or not given (a direct caller) -- the fold of before,
        sending exactly the statements of before.
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [Parameter(Mandatory)][long]$CollectionId, [string]$OneModel = '', [string]$ChangedSet = '', $Equivalence, [scriptblock]$Log)
    $p = @{ Invoke = $Invoke; CollectionId = $CollectionId; Log = $Log }
    if ($null -ne $Equivalence) { $p['Equivalence'] = $Equivalence }
    if ("$OneModel".Trim() -notin '', 'off' -and "$ChangedSet" -eq 'on' -and (Get-Command -Name Invoke-SIDataFindingFoldOnce -ErrorAction SilentlyContinue)) { return (Invoke-SIDataFindingFoldOnce @p) }
    Invoke-SIDataFindingFold @p
}
function Invoke-SIDataRemediationTasks {
    <#
    .SYNOPSIS  Builds the remediation tasks of the NEWEST complete collection (once; after the finding lifecycle processed it),
               over the newest collection built before it. Never throws.
               ONE BUILD AT A TIME: on a seam that holds a connection for a session (the data sync's own), the whole build runs
               under an exclusive lock (sp_getapplock 'si-remediation-task-build'); a second data sync that finds it held skips
               the tasks with one line (nothing changed -- never a build on half data). A build clears only its OWN working
               rows; the rows a build left behind when it ended abnormally are removed only while this build holds the lock.
               A seam without a session builds nothing (never a build without the lock).
    .PARAMETER Map            the finding field map (default: the run's data model, Get-SIFindingFieldMap)
    .PARAMETER KeepClosedDays how long a closed task is carried (default SI_Pro_FindingStateRetentionDays, else 365)
    .PARAMETER ReadEvidence   tests: { param($Invoke, [string[]]$DeviceIds) } -> evidence rows (default Get-SISoftwareEvidence)
    .PARAMETER FirstTake      the first write range's size in CIs (measured from there; default 256)
    #>
    param([Parameter(Mandatory)][scriptblock]$Invoke, [switch]$DryRun, [scriptblock]$Log, $Map, $ValueMaps, [int]$KeepClosedDays = 0,
          [scriptblock]$ReadEvidence, [int]$DevicesPerPage = 500, [switch]$Force, [int]$FirstTake = 0,
          # tests: { param([string[]]$Fields) } -> the build's SQL (the scale bench's reference build); default Get-SIRemediationTaskBuildSql
          [scriptblock]$BuildSql,
          # tests: the recommendation equivalence (its fold rules) instead of the run's data model
          $Equivalence,
          # #1484 the run's SI_Data_OneModel (on | off); '' = read here through the shared reader (Read-SIDataOneModelMode)
          [AllowEmptyString()][string]$OneModel = '',
          # ON DEMAND (diagnosis, the tests): every carriable CI is checked in full against its carry. 3.1.66 (owner 2026-12-01
          # "i propose these chk go out"): a run checks none (before: a rotating seventh + 10 % every run)
          [switch]$CheckAll,
          # #1524 where the step is (the data sync's progress record): param([string]$Phase, [long]$Done, [long]$Total); best effort
          [scriptblock]$OnProgress,
          # 2026-12-04 (datasync speed batch A, review 2): the data sync's SI_Data_ChangedSet mode -- the fold once runs only with it on
          # (not shadow) AND the one model on; '' (a direct caller) or off = the fold of before, the statements of before
          [AllowEmptyString()][string]$ChangedSet = '')
    if (-not $Log) { $Log = { param($l, $m) Write-Host ('[{0}] {1}' -f $l, $m) } }
    # #1524 PROGRESS: one plain line at each part's end (the inputs, the software evidence, the build, the clean-up) and at most
    # every 3 minutes inside the clean-up -- counts of rows and CIs only; the progress record (-OnProgress) at the same moments
    $siRtTell = {
        param([string]$Text, [long]$Done = -1, [long]$Total = -1)
        try { & $Log 'INFO' ('remediation tasks: ' + $Text) } catch { }
        if ($OnProgress) { try { $null = & $OnProgress ('remediation tasks: ' + $Text) $Done $Total } catch { } }
    }
    $buildId = [guid]::NewGuid().ToString()
    $st = @{ Staged = $false; Locked = $false; Changes = $false }
    # THE BUILD (under the lock when the seam can hold one)
    $work = {
        $p = @(@(& $Invoke (Get-SIRemediationTaskPendingSql) @{} 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
        if ($null -eq $p) { return [pscustomobject]@{ Status = 'ok'; Built = $false; Why = 'no complete collection' } }
        $g = { param($n) $x = $p[$n]; if ($x -is [System.DBNull]) { $null } else { $x } }
        $cid = [long](& $g 'CollectionId'); $ct = [datetime](& $g 'CollectionTime')
        $at = & $g 'RemediationTasksAt'; $ctx = & $g 'ContextAt'
        if (-not $Force -and $null -ne $at -and ($null -eq $ctx -or [datetime]$at -ge [datetime]$ctx)) {
            & $Log 'INFO' ('remediation tasks: no new collection since the one of {0:yyyy-MM-dd HH:mm} UTC -- its tasks stay as they are.' -f $ct)
            return [pscustomobject]@{ Status = 'ok'; Built = $false; Why = 'built' }
        }
        $stateAt = & $g 'StateAt'
        if ($null -eq $stateAt -or [datetime]$stateAt -lt $ct) {
            & $Log 'INFO' ('remediation tasks: the collection of {0:yyyy-MM-dd HH:mm} UTC waits for its findings'' lifecycle -- its tasks follow on the next run.' -f $ct)
            return [pscustomobject]@{ Status = 'ok'; Built = $false; Why = 'waits for the finding lifecycle' }
        }
        $base = & $g 'BaseId'
        $map = $Map
        if ($null -eq $map) { $map = Get-SIFindingFieldMap }
        if ($null -eq $map) {
            & $Log 'WARN' 'remediation tasks: the data model has no finding field map -- the tasks per asset are not built.'
            return [pscustomobject]@{ Status = 'no-map' }
        }
        $vmaps = $ValueMaps
        if ($null -eq $vmaps) { try { $vmaps = (Get-SIDataModelTemplate -Name 'value-maps').Document.maps } catch { $vmaps = $null } }
        $keepDays = $KeepClosedDays
        if ($keepDays -le 0) {
            $keepDays = 365
            $sv = Get-Variable -Name SI_Pro_FindingStateRetentionDays -Scope Global -ValueOnly -ErrorAction SilentlyContinue
            $n = 0; if ($null -ne $sv -and [int]::TryParse([string]$sv, [ref]$n) -and $n -gt 0) { $keepDays = $n }
        }
        $plan = Get-SIFindingFieldPlan -Map $map
        $rf = Get-SIRemediationTaskRuleFields -Plan $plan
        if (@($rf.Unknown).Count) { & $Log 'INFO' ('remediation tasks: the grouping rule reads {0}, which the stored findings do not carry -- such a source gives no task' -f (@($rf.Unknown) -join ', ')) }
        $fields = [string[]]@($rf.Known)
        if ($DryRun) {
            & $Log 'INFO' ('remediation tasks: the collection of {0:yyyy-MM-dd HH:mm} UTC would get its tasks; nothing is written.' -f $ct)
            return [pscustomobject]@{ Status = 'dry-run'; CollectionId = $cid }
        }
        $clock = [Diagnostics.Stopwatch]::StartNew()
        # working rows a build left behind (it ended abnormally): removed only while THIS build holds the lock -- then no other
        # build is running, so no running build's rows are ever touched
        if ($st.Locked) { $null = & $Invoke (Get-SIRemediationTaskStageSql -Part 'orphans') @{ BuildId = $buildId } 'nonquery' }
        $st.Staged = $true
        # #1364 the meaning rules (fold) applied to the collection first (idempotent; the findings per CI did the same): a finding that
        # is evidence on another of its CI gives no task of its own -- ONE task, the canonical finding's
        # #1484 SI_Data_OneModel (the ONE switch, read once for this build): on = the build from changes (a CI whose inputs did not
        # change is carried; checked every run); off = the full build below, exactly as before (the backup). The test seam -BuildSql
        # (a reference build) is always the full build. A database without the change tables yet builds in full (said).
        # (read before the fold since 2026-12-04: the fold once below follows it)
        $om = $OneModel
        if (-not $om) { $om = Resolve-SIRemediationTaskOneModel -Invoke $Invoke }
        # 2026-12-04 (datasync speed batch A): folded already under these rules (its fold mark) = not folded again -- the same rows.
        # The one model OFF or SI_Data_ChangedSet off / not given sends exactly the statements of before (SIv3-OneModelGuard): the fold as before
        $null = Invoke-SIRemediationTaskFold -Invoke $Invoke -CollectionId $cid -OneModel $om -ChangedSet $ChangedSet -Equivalence $Equivalence -Log $Log
        $chg = $false; $firstBuild = $false
        # a FIRST build (no base) has nothing to carry from and nothing to compare with: the full build, with no bookkeeping --
        # the next build records the inputs and shows which CIs are Stable, the one after it carries
        if ($om -ne 'off' -and -not $BuildSql -and $null -eq $base) { $firstBuild = $true }
        if ($om -ne 'off' -and -not $BuildSql -and -not $firstBuild) {
            $chg = ([int](& $Invoke (Get-SIRemediationTaskChangeSchemaSql) @{} 'scalar')) -eq 1
            if (-not $chg) { & $Log 'INFO' 'remediation tasks: the database does not have the tables of the build from changes yet (the updater adds them) -- every CI is built this run.' }
        }
        $st.Changes = $chg
        $fp = $null; $inp = $null; $prevDiff = 0; $full = $false; $again = $false
        $lap = [Diagnostics.Stopwatch]::StartNew(); $laps = New-Object System.Collections.Generic.List[string]
        while ($true) {
            if ($chg) {
                if ($null -eq $fp) { $fp = Get-SIRemediationTaskFingerprint -Fields $fields -Map $map -ValueMaps $vmaps -Equivalence $Equivalence -KeepDays $keepDays -MinAssets (Get-SIRemediationTaskMinAssets) }
                # 3.1.66 an unchanged finding keeps its hashes from the base build (Test-SIRemediationTaskRowCarry: both collections'
                # finding hashes current); on demand (-CheckAll) and a full build hash every finding
                $rowCarry = '0'
                if (-not $full -and -not $CheckAll -and $null -ne $base) { $rowCarry = Test-SIRemediationTaskRowCarry -Invoke $Invoke -CollectionId $cid -BaseId ([long]$base) -Log $Log }
                # #1670 (c): the step names what runs now -- ONE statement that can take an hour on a large install; its wait beat
                # moves the step's time every 5 minutes while it runs
                & $siRtTell ('the findings'' inputs are read and staged now ({0:N0} s so far; one statement -- it says it is still running every 5 min)' -f $clock.Elapsed.TotalSeconds)
                $narrow = Test-SIRemediationTaskNarrow -Invoke $Invoke -CollectionId $cid -Log $Log
                $inpP = @{ CollectionId = [string]$cid; BaseId = $(if ($null -ne $base) { [string]$base } else { '' }); BuildId = $buildId
                                                                                         Fingerprint = $fp; Force = $(if ($full) { '1' } else { '0' }); CheckAll = $(if ($CheckAll) { '1' } else { '0' }); RowCarry = $rowCarry }
                $readInp = { param([bool]$n) @(@(& $Invoke (Get-SIRemediationTaskInputSql -Fields $fields -Narrow:$n) $inpP 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1 }
                try { $inp = & $readInp $narrow }
                catch {
                    # (a name the narrow findings do not have on this database: the findings themselves, once; any other failure as before)
                    if (-not $narrow -or $_.Exception.Message -notmatch "Invalid column name|Invalid object name 'sidata\.FindingNarrow'") { throw }
                    & $Log 'INFO' ('remediation tasks: the narrow findings could not be read ({0}) -- the findings themselves are read' -f $_.Exception.Message)
                    $narrow = $false; $inp = & $readInp $false
                }
                $laps.Add(('inputs={0:N0} [ms: {1}]' -f $lap.Elapsed.TotalSeconds, $(if ($inp -and -not ($inp['Phases'] -is [System.DBNull])) { [string]$inp['Phases'] } else { '' }))); $lap.Restart()
                if ($inp) {
                    $iv = { param($n) $x = $inp[$n]; if ($null -eq $x -or $x -is [System.DBNull]) { 0L } else { [long]$x } }
                    $own = & $iv 'Owners'; $car = & $iv 'Carry'
                    & $siRtTell ('{0:N0} finding(s) of {1:N0} CI(s) read ({2:N0} s; {5:N0} unchanged finding(s) kept their hashes, the rest hashed); {3:N0} CI(s) to build, {4:N0} carried as they were' -f (& $iv 'FindingRows'), $own, $clock.Elapsed.TotalSeconds, ($own - $car), $car, (& $iv 'CarriedRows')) ($own - $car) $own
                    if ($narrow) { & $Log 'INFO' ('remediation tasks: the findings were read from this run''s narrow findings; {0:N0} with a list too long for its column were read in full' -f (& $iv 'DocRows')) }
                }
            }
            $sig = Invoke-SIRemediationTaskSignatures -Invoke $Invoke -CollectionId $cid -BuildId $buildId -Fields $fields -Map $map -Plan $plan -ValueMaps $vmaps -Changes:$chg
            $laps.Add(('signatures={0:N0}' -f $lap.Elapsed.TotalSeconds)); $lap.Restart()
            $ev = Invoke-SIRemediationTaskEvidence -Invoke $Invoke -CollectionId $cid -BuildId $buildId -Fields $fields -ReadEvidence $ReadEvidence -DevicesPerPage $DevicesPerPage -Changes:$chg
            if ($ev.Failed -gt 0) {
                & $Log 'WARN' ('remediation tasks: the software evidence of {0} CI(s) could not be read ({1} page(s): {2}) -- their tasks are kept exactly as they were this run; every other CI is built.' -f $ev.Held.Count, $ev.Failed, $ev.Error)
            }
            $laps.Add(('evidence={0:N0}' -f $lap.Elapsed.TotalSeconds)); $lap.Restart()
            & $siRtTell ('the software evidence of {0:N0} software unit(s) read ({1:N0} s) -- the tasks are built now' -f [long]$ev.Read, $clock.Elapsed.TotalSeconds)
            $sql = $(if ($BuildSql) { [string](& $BuildSql $fields) } else { Get-SIRemediationTaskBuildSql -Fields $fields -Changes:$chg })
            $bp = @{ CollectionId = [string]$cid; BaseId = $(if ($null -ne $base) { [string]$base } else { '' }); BuildId = $buildId; KeepClosedDays = [string]$keepDays
                     HoldOwners = (ConvertTo-Json -InputObject @($ev.Held.ToArray()) -Compress); FirstTake = [string]$FirstTake
                     MinAssets = [string](Get-SIRemediationTaskMinAssets) }
            if ($chg) { $bp['Fingerprint'] = $fp; $bp['PrevDiff'] = [string]$prevDiff; $bp['Why'] = $(if ($inp -and -not ($inp['Why'] -is [System.DBNull])) { [string]$inp['Why'] } else { '' }) }
            $r = @(@(& $Invoke $sql $bp 'reader') | ForEach-Object { $_ } | Where-Object { $null -ne $_ }) | Select-Object -First 1
            $v = { param($n) if ($null -eq $r) { 0 } else { $x = $r[$n]; if ($x -is [System.DBNull]) { 0 } else { [long]$x } } }
            $laps.Add(('build={0:N0}' -f $lap.Elapsed.TotalSeconds)); $lap.Restart()
            # THE CHECK found a difference: nothing was marked -- the collection is built again now with every CI in full (and the
            # next run builds in full too), the working rows of this pass dropped first
            if ($chg -and -not $full -and (& $v 'SampleDiff') -gt 0) {
                $prevDiff = [int](& $v 'SampleDiff'); $full = $true; $again = $true
                & $Log 'WARN' ('remediation tasks: the check of the build from changes found {0} CI(s) whose carried tasks differ from a full build -- the collection is built again now with every CI in full before it is marked.' -f $prevDiff)
                $null = & $Invoke (Get-SIRemediationTaskStageSql -Part 'clear') @{ BuildId = $buildId } 'nonquery'
                continue
            }
            break
        }
        # the task rows of collections older than the base are removed (the base and this one stay)
        # 3.1.68 part 2 (RUN-WEIGHT-1, owner "remove all the code that touches old collections"): in a run (build scope 'newest') they
        # are left to the data sync's idle mode (Invoke-SIRemediationTaskRetentionIdle: the same two statements, the same base)
        $removed = 0L
        $keepFrom = $(if ($null -ne $base) { [long]$base } else { $cid })
        $rtOlder = -not ((Get-Command -Name Get-SIDataBuildScope -ErrorAction SilentlyContinue) -and (Get-SIDataBuildScope) -eq 'newest')
        if ($rtOlder) { & $siRtTell ('the tasks are built ({0:N0} s) -- the rows of older collections are removed now' -f $clock.Elapsed.TotalSeconds) (& $v 'Tasks') (& $v 'Tasks') }
        else { & $siRtTell ('the tasks are built ({0:N0} s) -- the rows of older collections are removed in idle time' -f $clock.Elapsed.TotalSeconds) (& $v 'Tasks') (& $v 'Tasks') }
        $rtSaid = [Diagnostics.Stopwatch]::StartNew(); $workRemoved = 0L
        while ($rtOlder) {
            $n = [long](& $Invoke (Get-SIRemediationTaskRetentionSql) @{ KeepFrom = [string]$keepFrom; Take = '20000' } 'scalar')
            $removed += $n
            if ($n -le 0) { break }
            if ($rtSaid.Elapsed.TotalSeconds -ge 180) { & $siRtTell ('{0:N0} task row(s) of older collections removed so far' -f $removed) $removed; $rtSaid.Restart() }
        }
        if ($chg -and $rtOlder) {
            # #1484 the change inputs go with the task rows (the same retention), and working rows a build left behind
            while ($true) {
                $n = [long](& $Invoke (Get-SIRemediationTaskChangeRetentionSql) @{ KeepFrom = [string]$keepFrom; Take = '20000'; BuildId = $buildId } 'scalar')
                if ($n -le 0) { break }
                $workRemoved += $n
                if ($rtSaid.Elapsed.TotalSeconds -ge 180) { & $siRtTell ('{0:N0} working row(s) of earlier builds removed so far' -f $workRemoved) $workRemoved; $rtSaid.Restart() }
            }
        }
        $res = [pscustomobject]@{ Status = 'ok'; Built = $true; CollectionId = $cid; BaseId = $base; Tasks = (& $v 'Tasks'); Open = (& $v 'Open'); Closed = (& $v 'Closed')
                                  NewlyClosed = (& $v 'NewlyClosed'); Kept = (& $v 'Kept'); Reopened = (& $v 'Reopened'); Links = (& $v 'Links'); Findings = (& $v 'Findings')
                                  NoTask = (& $v 'NoTask'); OwnRows = (& $v 'OwnRows'); CompleteReports = (& $v 'CompleteReports'); LinkStates = $(if ($r -and -not ($r['LinkStates'] -is [System.DBNull])) { [string]$r['LinkStates'] } else { '' }); Signatures = $sig.Signatures; Bundled = $ev.Bundled; EvidenceRead = $ev.Read; Removed = $removed
                                  WriteRanges = (& $v 'WriteRanges'); Held = (& $v 'Held'); EvidenceFailed = $ev.Failed; Locked = [bool]$st.Locked
                                  HeldLists = $(if ($r -is [System.Collections.IDictionary] -and $r.Contains('HeldLists') -and -not ($r['HeldLists'] -is [System.DBNull])) { [int]$r['HeldLists'] } else { 0 })
                                  Seconds = [Math]::Round($clock.Elapsed.TotalSeconds, 1)
                                  Phases = ('{0}; retention={1:N0} s; in the build (ms): {2}' -f ($laps -join ' s; '), $lap.Elapsed.TotalSeconds, $(if ($r -and -not ($r['BuildPhases'] -is [System.DBNull])) { [string]$r['BuildPhases'] } else { '' })) }
        # #1484 how the build was made (SI_Data_OneModel): from changes -- carried / built / checked, and why every CI was built when
        # it was -- or in full (one model off)
        $res | Add-Member -NotePropertyName OneModel -NotePropertyValue $(if ($om -eq 'off') { 'off' } else { 'on' })
        $res | Add-Member -NotePropertyName FromChanges -NotePropertyValue $chg
        $res | Add-Member -NotePropertyName FirstBuild -NotePropertyValue $firstBuild
        # 3.1.66 the unchanged findings whose hashes were kept from the base build (the rest were hashed)
        $res | Add-Member -NotePropertyName HashesKept -NotePropertyValue $(if ($inp -and $inp['CarriedRows'] -isnot [System.DBNull] -and $null -ne $inp['CarriedRows']) { [long]$inp['CarriedRows'] } else { 0L })
        $res | Add-Member -NotePropertyName Carried -NotePropertyValue $(if ($chg) { (& $v 'Carried') } else { 0 })
        $res | Add-Member -NotePropertyName BuiltCis -NotePropertyValue $(if ($chg) { (& $v 'Built') } else { 0 })
        $res | Add-Member -NotePropertyName Checked -NotePropertyValue $(if ($chg) { (& $v 'Sampled') } else { 0 })
        $res | Add-Member -NotePropertyName CheckDifferences -NotePropertyValue $prevDiff
        $res | Add-Member -NotePropertyName FullWhy -NotePropertyValue $(if ($chg -and $inp -and -not ($inp['Why'] -is [System.DBNull])) { [string]$inp['Why'] } else { '' })
        $how = ''
        if ($om -eq 'off') { $how = ' -- built in full (one model off: the full build, as before)' }
        elseif ($firstBuild) { $how = ' -- built in full (a first build: there is no previous build to carry from)' }
        elseif ($chg) {
            $how = (' -- from changes: carried {0} CI(s) (states not listed), built {1}' -f $res.Carried, $res.BuiltCis)
            # (the check is on demand only since 3.1.66 -- -CheckAll; a run says nothing about it)
            if ($res.Checked -gt 0) { $how += (', of which {0} checked in full against their carry' -f $res.Checked) }
            if ($again) { $how += (' -- the check differed on {0} CI(s): the collection was built again with every CI in full' -f $prevDiff) }
            elseif ($res.FullWhy) { $how += (' -- every CI built: ' + $res.FullWhy) }
        }
        & $Log 'OK' ('remediation tasks: the collection of {0:yyyy-MM-dd HH:mm} UTC -- {1} task(s) ({2} open, {3} closed, {4} closed this run, {5} kept as they were while their findings are not known), {6} finding(s) without a known fix get no task ({7} s: {8}){9}' -f `
            $ct, $res.Tasks, $res.Open, $res.Closed, $res.NewlyClosed, $res.Kept, $res.NoTask, $res.Seconds, $res.Phases, $how)
        # #1884 the tasks that were kept as they were: WHICH ones (ids only), so a kept task can be looked up from the log
        if ([long]$res.Kept -gt 0) { Write-SIRemediationTaskKeptIds -Invoke $Invoke -CollectionId $cid -Kept ([long]$res.Kept) -Log $Log }
        # #1403 one line per run: the software tasks held because their findings' affected software lists are not complete
        if ($res.HeldLists -gt 0) { & $Log 'INFO' ('remediation tasks: {0} software task(s) kept open as they were -- their findings name more affected software than SecurityInsight keeps (or a list could not be read in full, or nothing says that it is whole): never closed on a product the list may only have left out' -f $res.HeldLists) }
        return $res
    }
    try {
        if (([int](& $Invoke (Get-SIRemediationTaskSchemaCheckSql) @{} 'scalar')) -ne 1) {
            & $Log 'INFO' 'remediation tasks: the database does not have the task tables yet (the updater adds them) -- the tasks per asset are not built.'
            return [pscustomobject]@{ Status = 'no-schema' }
        }
        if ($DryRun) { return (& $work) }
        # NEVER WITHOUT THE LOCK: a seam that cannot hold a connection for a session builds no tasks (said) -- another build's
        # clean-up could otherwise remove this build's working rows
        $sp = $Invoke.PSObject.Properties['SISqlSession']
        if ($null -eq $sp -or -not [bool]$sp.Value) {
            & $Log 'WARN' 'remediation tasks: this database connection cannot hold the build lock -- the tasks per asset are not built this run (they show the last complete set).'
            return [pscustomobject]@{ Status = 'no-lock'; Built = $false; Why = 'no session to hold the build lock' }
        }
        $box = @{ R = $null }
        $onSession = {
            param($Run)
            $lk = [int](& $Run (Get-SIRemediationTaskLockSql -Part 'take') 'scalar')
            if ($lk -lt 0) {
                & $Log 'INFO' 'remediation tasks: another data sync is building the tasks right now -- this run leaves them to it (nothing is changed here; the tasks are built once).'
                $box.R = [pscustomobject]@{ Status = 'ok'; Built = $false; Why = 'busy' }
                return 0
            }
            $st.Locked = $true
            try { $box.R = & $work }
            finally { try { $null = & $Run (Get-SIRemediationTaskLockSql -Part 'release') 'scalar' } catch { } }
            return 0
        }
        # #1670 (c): this session only HOLDS the build lock -- the work is the seam's own calls, each with its own wait beat -- so
        # it is no wait and has no beat of its own (SIWaitBeat = 'off', never sent as a parameter)
        $null = & $Invoke $null @{ SIWaitBeat = 'off' } 'session' $onSession
        return $box.R
    } catch {
        & $Log 'WARN' ('remediation tasks: not completed this run -- {0}. Tried again on the next run; the tasks per asset show the last complete set.' -f $_.Exception.Message)
        return [pscustomobject]@{ Status = 'failed'; Error = $_.Exception.Message }
    } finally {
        if ($st.Staged) { try { $null = & $Invoke (Get-SIRemediationTaskStageSql -Part 'clear') @{ BuildId = $buildId } 'nonquery' } catch { } }
        # #1484 this build's finding-row working rows (the build from changes)
        if ($st.Changes) { try { $null = & $Invoke 'DELETE FROM sidata.RemediationTaskRowStage WHERE BuildId = CONVERT(uniqueidentifier, @BuildId) AND NOT EXISTS (SELECT 1 FROM sidata.RemediationTaskBuildInput WHERE BuildId = CONVERT(uniqueidentifier, @BuildId));' @{ BuildId = $buildId } 'nonquery' } catch { } }
    }
}
