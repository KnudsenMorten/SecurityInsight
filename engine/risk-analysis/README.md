# SecurityInsight v2.2 — Risk Analysis Queries

## Engine contract (matches today)

The `SecurityInsight_RiskAnalysis` engine reads **exactly two files** from `risk-analysis-detection/`:

| File | Purpose |
|---|---|
| `RiskAnalysis_Queries_Locked.yaml`   | Curated set, ships in repo |
| `RiskAnalysis_Queries_Custom.yaml`   | Customer additions / overrides |

**v2.2.228+** — `$global:SettingsPath` is no longer required. The engine walks up from its own `$PSScriptRoot` looking for a `risk-analysis-detection/` sibling (depth cap 6) and finds the YAMLs there. Same walk-up applies to `riskscore_weighted.schema.custom.json` (the weighted-factors config used by `Get-WeightedFactorsConfig`). Set `$global:SettingsPath` explicitly only when shipping the YAML / JSON outside the standard `risk-analysis-detection/` layout — the launcher then honors the override.

## Folder layout

```
SecurityInsight/
├── risk-analysis-detection/                      <- the catalog the engine READS
│   ├── RiskAnalysis_Queries_Locked.yaml     (118 reports, 4 templates -- SOURCE OF TRUTH)
│   ├── RiskAnalysis_Queries_Dev.yaml        (developer-only, gitignored)
│   └── RiskAnalysis_Queries_Custom.sample.yaml   (customer override, wins last)
└── engine/risk-analysis/
    ├── Invoke-RiskAnalysis.ps1               <- the engine
    ├── _shared/                              <- RA-*.ps1, dot-sourced in place
    ├── tools/                                <- helpers; NONE of them rebuild the catalog
    │   ├── Build-QueriesDoc.ps1              <- generates DOCS from the catalog
    │   └── Fix-CollectionTimeWhere.ps1
    ├── _samples/
    └── README.md
```

**Edit `risk-analysis-detection/RiskAnalysis_Queries_Locked.yaml` directly.** It is maintained by hand and is the
source of truth. Nothing generates it.

**Per-report bucket metadata** (preserves the v2.1 `UseQueryBucketing=true` pattern for heavy reports). Add a `ReportTemplate:` block on any source-yaml Report to opt in:

```yaml
- ReportName: Endpoint_Missing_CVEs_Detailed_v22
  ReportTemplate:
    UseQueryBucketing:      true
    DefaultBucketCount:     2
    BucketPlaceholderToken: __BUCKET_FILTER__
  ReportPurpose: ...
```

Without the block, defaults to `UseQueryBucketing=false / DefaultBucketCount=1`. Hand-edits to `ReportTemplates[]` in the locked file are NOT preserved across rebuilds — put bucket settings in the source yaml's per-report block (it's the source of truth).

## Catalog summary

| Wave | What | Count |
|---|---|---|
| 0  | Sample reference queries | 3 |
| 1  | Identity (16) | 16 |
| 2  | Endpoint (12) | 12 |
| 3  | Azure (12) | 12 |
| 4  | Cross-engine + Hygiene (10) | 10 |
| 5  | NEW findings (Identity 8 + Endpoint 6 + Azure 10 + CrossEngine 4 + Hygiene 2) | 30 |
| 6  | Detailed companions (auto-generated, 1:1 with Summary) | 80 |
| **Total in `locked/RiskAnalysis_Queries_Locked.yaml`** | | **160** |

## v2.1 → v2.2

| | v2.1 | v2.2 |
|---|---|---|
| Total reports | 106 | **160** |
| Unique findings | 53 | **80** |
| Source-of-truth columns | tag arrays + EG rawData | **typed flat columns (169 endpoint, 146 identity, 308 azure)** |
| Cross-engine joins | manual | **schema-driven** |
| `MoreInfoUrl` / `Links` | none | **on every Wave-5 report**; Wave-1-4 inherit via Detailed projection |
| Tag-string parsing in queries | yes | **none** (tags absorbed at profile time → typed columns) |
| Risk-factor pre-derivation | none | **23 derived flat cols** (`UnsupportedOSDetected`, `IsOrphanSPN`, `HasOpenAdminPort`, `RiskFactorCount`, …) |
| Schema declaration | implicit | `schemaVersion 2.3.4` |

## Cross-engine join keys

| Key | Endpoint | Identity | Azure |
|---|---|---|---|
| `AzureResourceId` | when device is Azure VM | n/a | primary |
| `AadDeviceId` | yes | yes (device-bound MFA) | n/a |
| `Upn` / `AppId` | n/a | yes | RBAC `assignedIdentity` |
| `cmdbId` | yes | yes | yes |
| `MachineGroup` (MDE) | yes | n/a | n/a |

## Conventions

- Latest snapshot per query: `where CollectionTime == toscalar(<table> | summarize max(CollectionTime))`
- 100% zero-footprint: typed columns + `ExposureGraph*` joins only. Raw tag arrays are absorbed at profile time via `hasTag` and surface as typed columns (`cmdbId`, `cmdbName`, `SIRules`, …) — queries never re-parse them.
- Standard `OutputPropertyOrder` shape so PowerBI / Workbook / CSV templates stay unchanged.
- `MoreInfoUrl` (string) + `Links` (dynamic `[{label,url}]`) on Wave-5 reports for clickable remediation references in dashboards.
