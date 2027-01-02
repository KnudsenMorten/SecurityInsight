# Support access

Invardia can help you with SecurityInsight only through the **Invardia Support app**: an app registration that **you**
create in your own tenant, at the level **you** choose, and that you can disable or remove at any time. Without it,
Invardia has no access to your install at all. Most installs never need it: SecurityInsight updates and repairs itself
without any contact.

## The three levels

**Read only.** Invardia support sees the reports your installation sends, but can open no support session and gets no
administrator rights in your database. You choose this level in Invardia's customer portal. When you lower the level
to *Read only* or *None*, a session that is still open is closed at the next half-hourly report.

The other two levels are *Troubleshoot* and *Setup*:

| | Troubleshoot | Setup |
|---|---|---|
| Purpose | Read what is wrong | Read, and run SecurityInsight's setup scripts to repair |
| Microsoft Graph | Read-only application permissions | The read permissions, plus what the setup scripts need to create and repair SecurityInsight's own app registrations and groups |
| SecurityInsight's resource group | Reader and Log Analytics Reader | Contributor, and role assignment limited to the roles SecurityInsight's own identities use, to service principals only |
| SecurityInsight's Key Vault | Key Vault Reader: the vault's metadata, never a secret value | Key Vault Secrets Officer: can repair a secret |
| SecurityInsight's databases | Its own database user in a read-only role (metadata, health and query plans; no table data); read access to data just in time | Its own database user in a read-only role; database admin just in time |
| SecurityInsight's sign-in app registration | None | None: the install's own updater owns it |

The exact list of the Support app's permissions per level is on the page of Invardia's script that creates it (below).
SecurityInsight adds only its own part: the Key Vault role and the database access.

The Support app has its own database user in a
read-only role (metadata, health and query plans; no table data). When a support session you asked for needs more, SecurityInsight's
support grant opens it **just in time**: at most the level you chose, for at most 8 hours, recorded, and closed again by
three independent checks. An update never takes a right away: an install that still gives the Support app standing admin
from an earlier release keeps it, the update says so, and one recorded support step removes it; your own administrators keep the database admin group. See
[SQL access](sql-access). The Support app is never the engine's identity and never runs your pipeline.

**The installer is run by a person at your company, never by the Support app.** An installation, and running the installer
again, needs administration of the database, which the Support app never gets. The person needs *Owner* (or *Contributor* +
*User Access Administrator*) on the subscription. Installing through the Support app opens again when the installer does its
database steps through SecurityInsight's own database setup job.

![Who signs in to what: people through Entra sign-in to the web app only; the engine jobs, the web app, the MCP server, the updater and asset tagging each with their own managed identity and only the rights of their job; the optional Invardia Support app with its own read-only database user, more just in time, and the Key Vault role of its level](images/identities-access.png)

## How you give and remove it

1. Create the Invardia Support app with Invardia's script; its page is
   https://invardia.com/docs/invardia/scripts/New-InvardiaSupportApp/.
2. Choose *Troubleshoot* or *Setup* in the guided install, or give it later with SecurityInsight's
   `Grant-SISupportAccess` script (https://invardia.com/docs/si/scripts/Grant-SISupportAccess/).
3. Take it away with `Grant-SISupportAccess -Remove`: every grant, its database user, your consent and the signed support
   queries go. SecurityInsight records it with the time, and it stays so: no update or repair gives support access again.
   Only you do: run the script without `-Remove`, or choose a level in Invardia's customer portal afterwards. In the portal
   choose *None* first and then the level; the same level chosen again is not a new choice. Or delete the app
   registration, or disable it in the portal.

## Its secret, under your control

The Support app signs in with a client secret that is stored at Invardia, never in your install. In Invardia's customer
portal you control the secret per environment:

| Control | Choices |
|---|---|
| State | Enabled or Disabled |
| Lifetime | 1 to 730 days |
| Renewal | *Automatic* (the default on rings 0-2), *Approval required* (the default for ring 3 customers) or *Off* |

- **Automatic:** 7 days before expiry Invardia adds a new secret with your lifetime, proves a sign-in with it, and only
  then removes the old one. A failure keeps the old secret, and you are told. Every renewal is recorded.
- **Approval required:** your portal administrators approve each renewal by link: weekly from 30 days before expiry,
  daily from 14 days.
- A secret with a lifetime under 7 days is never renewed: it closes by itself, for example after one task.
- Every week Invardia checks that the app can still sign in and reads its own credential dates. The portal shows the
  expiry, *disabled by the customer* or *cannot sign in*. A disabled or removed app is never renewed.

## Every support action is recorded

- A support session starts with a stated reason or ticket, recorded before anything is read or changed.
- Every database statement goes through Invardia's audited call: the audit row (server, database, the statement's
  SHA-256, the purpose) is written before it runs, then its outcome.
- Changes to an existing install are made with SecurityInsight's own published scripts, never by hand, each with a plan
  first, a rollback record, and a check of the next runs afterwards.
- What support did is shown in your activity log at Invardia, and the database's own audit goes to your Log Analytics
  workspace.
- The *Access* page in the web app (SuperAdmin) lists the support sessions Invardia Support opened on your databases,
  newest first, the newest 50: when, who at Invardia asked, the level, until when the access lasts, the ticket, the
  reason and the Invardia Support app it came through.

## Release spot checks

On rings 0-2, for a short period after a new release, Invardia's support may read counts through the Support app to
judge the release: read only, recorded before each read, counts and verdicts only. Your environment's switch "release
spot checks allowed" turns this off without leaving the ring. See [Releases, rings and waves](releases).

## What Invardia cannot do

- Reach your install without the Support app, or after you disabled or removed it.
- Read a secret value at the *Troubleshoot* level.
- Use the engine identity, or change SecurityInsight's code outside a signed release.
- Keep anything it read: spot checks store counts and verdicts only.
