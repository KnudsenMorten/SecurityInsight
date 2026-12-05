# The protection score

The protection score is one number from 0 to 100 that says how well your assets are protected. Higher is better. It is
part of both editions. You see it on the Executive overview, in the Executive report and on the wall board, and in
SecurityInsight Pro also in the management mail. The formula, with your own settings, is shown next to every protection score.

## How it is worked out

**What counts.** Every active asset that can carry findings: devices, identities (groups are left out), cloud resources
and public IP addresses. An asset with no tier counts as Tier 3.

**One fix is one item.** Every open finding that is not exempted is something to fix. Findings that one recommended
update fixes count as one item, however many CVEs it closes; the item takes the highest severity of its findings. Every
other finding (a configuration, identity or Azure finding, an attack path, a CVE without a fix) is one item of its own.

**An asset's health.** Each asset starts at 100. Every open item takes points off, by its severity:

| Severity | Points per open item (default) |
|---|---|
| Very High | 25 |
| High | 10 |
| Medium | 3 |
| Low | 1 |

Medium and Low items together take at most 20 points from one asset, so many small findings cannot outweigh a Very
High one. Health never goes below 0. An asset with no open item has a health of 100.

**The score.** The average health of each tier counts with a fixed share of the score, whatever the number of assets in
the tier:

| Tier | Share (default) |
|---|---|
| Tier 0 | 40 % |
| Tier 1 | 30 % |
| Tier 2 | 20 % |
| Tier 3 | 10 % |

`score = Tier 0 average health x 40 % + Tier 1 x 30 % + Tier 2 x 20 % + Tier 3 x 10 %`

A tier with no assets hands its share to the tiers that have assets, in proportion. The score is rounded to one
decimal.

Beside the score, the number of assets in good standing is shown: assets with no open Very High or High item.

## Actual Risks and Within Accepted Lifecycle

Your management may accept that a new patch takes some time to roll out. So the score has two views:

| View | What counts |
|---|---|
| **Actual Risks** (the default) | Every open item, from the day it is found. |
| **Within Accepted Lifecycle** | An open finding counts as a risk only after its accepted time to fix. |

The accepted time to fix applies to patch findings: a vulnerability with a vendor fix. By default a patch finding counts
after 30 days, for every asset type. Every other finding counts from the day it is found (0 days by default). The age of
a finding is the release date of its fix when known, else the date its source first saw it, else the date
SecurityInsight first found it. A finding with no date always counts.

The Security recommendations Summary and Detailed pages, and the wall board's table, have the same choice above the
table. The choice follows into the Summary drill-down and the exports.

## Settings

All on *Configuration > Settings*, card *Protection score*. A change applies from the next run; stored runs keep the
score they had.

| Setting | Default | What it does |
|---|---|---|
| Protection score: points per open fix | Very High=25, High=10, Medium=3, Low=1 | The points each open item takes from an asset's health. A severity at 0 does not count. |
| Protection score: Medium and Low cost at most | 20 | The most points Medium and Low items together take from one asset. 0 = they do not count. |
| Protection score: share of each tier | 40, 30, 20, 10 | The share of Tier 0 to Tier 3, in percent. |
| Protection Score: accepted lifecycle (devices, identities, cloud resources, public IPs) | 30 days each | How long a patch finding may be open before it counts in *Within Accepted Lifecycle*. 0 = both views count it at once. |
| Protection Score: grace for other findings (per asset type) | 0 days | The same for findings that are not patches. |

A change in the score against a run from before release 3.1.46 shows *not comparable*, because the score was worked out
another way then.
