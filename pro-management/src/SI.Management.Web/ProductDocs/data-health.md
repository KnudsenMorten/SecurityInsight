# Data health

SecurityInsight checks its own data every day. It asks the sources again for a random sample of what it collected and
compares the answers with what it stored. While the data is not healthy, nothing leaves SecurityInsight: no ticket is
closed, nothing is handed to your CMDB or ServiceNow, no tag is written. Releases to other customers wait as well.

![Check, hold and release: a safety check holds, refuses or stops a step that would do damage and records an event; the next good run clears it, or a SuperAdmin releases the held set once. The daily data health check turns Unhealthy after three anomalous days, then every data-out channel plans and reports only until one good day](images/guards-data-health.png)

## What is checked

Every day, inside the verification job, as the engine identity and read only:

| Source | Asked again | Compared in the newest collection | Default margin |
|---|---|---|---|
| Entra users and groups | Microsoft Graph | Present; sign-in name and enabled state | 1 % |
| Entra applications and service principals | Microsoft Graph | Present; application id and enabled state | 1 % |
| Defender devices | Defender for Endpoint | Present; Entra device id | 2 % |
| Azure resources | Azure Resource Graph, the resource types that become assets | Present; type and location | 3 % |
| Defender for Cloud recommendations | Azure Resource Graph | The unhealthy count per resource | 5 % |
| Vulnerabilities | Defender for Endpoint, for the sampled devices | Present in the newest complete Risk Analysis | 5 % |
| Risk Analysis, per report with vulnerability findings | The same answers | Matched, missing and extra findings | 3 % |

**The count.** For every source, SecurityInsight compares how many records the source holds with how many the newest
collection holds. What the source holds and SecurityInsight does not counts as *missing*.

**The sample.** A fixed sample of 50 records per source (all of them when there are 50 or fewer), picked at random every
day, so it is never the same records. Each sampled record is read again from the source and its key fields are
compared. The sample does not grow with your tenant; the count does the scaling. A record the source created after the
newest collection is not asked about. What differs only because the source changed after the collection (for example a
vulnerability fixed since) is counted and shown separately, never against the margin. A source that could not be read
in full counts as *not checked*, never as healthy.

**Defender for Cloud is optional per subscription.** A subscription without it counts as a complete answer with no
findings and never makes your data unhealthy. Findings reported there earlier are kept as not known. They are never
closed as fixed, and they go on when Defender for Cloud answers again.

**The margin.** A source or report is *anomalous* when more records differ than its margin allows:
`allowed = max(minimum, floor(checked x percent / 100))`, with a minimum of 5. When the sample covers every record of a
source, missing and differing records are judged together. For a larger source, the missing records are judged against
the margin of the source's count, and the differing ones against the margin of the sample. An Admin can change every
margin in *Settings*.

## The states

| State | Meaning | How it changes |
|---|---|---|
| **Healthy** | The data matches its sources within the margins | Turns Unhealthy after **three** anomalous daily cycles in a row |
| **Unhealthy** | Something has been wrong for three days | Turns Healthy again after **one** good cycle |

A cycle that could not check everything and found nothing anomalous changes nothing: an unreadable source never makes
the data look healthy. A new install starts Healthy, so a release never holds data-out on its first day.

## What Unhealthy does

**Data-out is held, per channel.** Every channel that writes outside SecurityInsight asks the state before it writes:

| Channel | While Unhealthy |
|---|---|
| Vulnerability connectors (SQL, REST, ServiceNow) | Plan and report only: nothing is opened or closed |
| ServiceNow CMDB | Plan only |
| SQL CMDB hand-off | Nothing handed over, nothing retired |
| Asset tagging | Report only |
| Every data-out output | Held; what it sent last stays |

The calculation goes on: collections, the CI build and Risk Analysis still run, and the web app shows the newest data.

**Letting one channel through.** A SuperAdmin can let one channel through on *Configuration > Connectors > Data-health hold*, with a reason
of at least 10 characters. It is recorded on the audit trail and lasts until the data is Healthy again; then it ends by
itself. An override from an earlier Unhealthy period never counts.

**Releases wait.** When an install turned Unhealthy after it took a new version, that version is not promoted to the
next ring while that install stays Unhealthy or stops reporting. An override needs a recorded release approval with a
reason. A channel override at your install never lifts that hold. See [Releases, rings and waves](releases).

## Where you see it

- **The header** shows *Data health: Healthy* or *Unhealthy*, linked to the page, once a cycle has run.
- **Configuration > Connectors > Data-health hold** shows the state, the channels held or let through, the result per source and per report
  for any of the last 30 cycles, and the records that did not match.
- **Invardia** receives the state and the counts per source and per report, at the end of every cycle and at once when
  the state changes. Counts only: never a record's name, id or value, never a person. An install that sends nothing for
  48 hours is shown as *Unknown* at Invardia and counted as not healthy.

## Settings

| Setting | Default | What it does |
|---|---|---|
| `SI_DataHealth_Margin_EntraUsers`, `_EntraApps`, `_Devices`, `_Azure`, `_DefenderForCloud`, `_Vulnerabilities`, `_RiskAnalysis` | 1, 1, 2, 3, 5, 5, 3 (%) | The margin per source |
| `SI_DataHealth_MarginMinimum` | 5 | The fewest differing records any margin allows |
