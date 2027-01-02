# SecurityInsight release notes

<!-- install lines: from setup/install-parameters.json (installer) -->
**Install SecurityInsight Community** in Azure Cloud Shell (PowerShell) with two lines: line 1 downloads the installer
from the latest public release, line 2 runs it. Every other setting is a parameter of line 2 with its default.

```powershell
Invoke-WebRequest https://github.com/KnudsenMorten/SecurityInsight/releases/latest/download/Install-SecurityInsight.ps1 -OutFile Install-SecurityInsight.ps1
./Install-SecurityInsight.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>'
```

SecurityInsight Pro and the Pro trial install from invardia.com, never from GitHub: start at
[invardia.com/trial](https://invardia.com/trial/), and your installation page there gives your two lines.
<!-- /install lines -->

## v3.1.142 — Updates follow your choice for support access

This is a security release.

3.1.141, 3.1.140 and 3.1.139 were not released by themselves: everything listed under 3.1.141 and 3.1.140 below comes with this version, also what to read
before the update. Everything listed under 3.1.138, 3.1.137, 3.1.136 and 3.1.135 applies as well.

### Fixes

- **fix: every update reads your latest choice for support access, and follows it.**
- **fix: the updater checks the sizes of the database, the jobs and the web app every night**, also when there is no new version. It uses the sizes you set, and otherwise our own. A size can go up or down, and that can change the Azure cost.
- **fix: the updater's own failure report to Invardia names the error code.**

## v3.1.141 — The database setup puts its own old link right

This is a security release.

3.1.140 and 3.1.139 were not released by themselves: everything listed under 3.1.140 below comes with this version, also what to read before the
update. Everything listed under 3.1.138, 3.1.137, 3.1.136 and 3.1.135 applies as well.

### Fixes

- **fix: the database setup puts an old link between two of its own tables into its present form.** Before, it stopped there and changed nothing. No row is
  touched. Any other link that deletes rows along still stops the setup, and the log names it.
- **fix: the update no longer warns about database rights that only an administrator's step needs.**

## v3.1.140 — Support access stays as you chose it

This is a security release.

3.1.139 was not released by itself: what it brings comes with this version and is listed here too. Everything listed under 3.1.138, 3.1.137,
3.1.136 and 3.1.135 applies as well.

### Please read before the update

- **The advice on administrator accounts starts with an emergency account.** The texts in the reports and on the findings say first to name and test an
  emergency account, and never to change that account or the last Global Administrator. Tasks already open in ServiceNow keep their old text until they change.
- **Your own database triggers do not run with what the setup writes.** When your database has a trigger that is not part of SecurityInsight, each write of
  the setup that would start it switches it off and on again in the same transaction. For everybody else it stays on. The change log names the trigger and the
  time. If a trigger can not be switched off, that step is not done, and the log says why.
- **To give support access again in the portal after you took it away: choose None first, then the level.**
- **Some attack-path findings close after two complete nights, as "Report changed".** They are the ones that ended at a lock on an Azure resource.
  Nothing was solved, and they don't count as fixed. A path to the resource itself stays.

### Fixes

- **fix: when you take support access away, it stays away until you give it again.** You give it again with the script Grant-SISupportAccess or with a level
  you choose yourself in the portal. Database sessions of support that are still open are ended too, and the script says so when one is left.
- **fix: security improvement.** The product's own database procedure is checked against the shipped text at every administrator run.
- **fix: nothing goes back to an older version by itself after a finished update.**
- **fix: many new findings go to ServiceNow without waiting for a person.** A round of updates or a new vulnerability can open very many findings in one
  night. Only findings that are closed because another entry replaced them are counted for the stop.
- **fix: the first time waits only once.** When a complete sending has already closed findings for replaced entries, the first-time stop is behind you.

### Also in this version, from 3.1.139

- **fix: a lock is no longer the end of an attack path.** A lock only protects a resource from being changed or deleted by mistake.
- **fix: findings of one asset with a new key no longer hold back other assets.** Only the assets concerned wait for one night.
- **fix: the Guards page also shows the checks of the asset sync and of the mail job.**
- **When Azure can't read one of our tables for a while, the reports wait for it.** They wait an hour at most, and the job page says so.
- **fix: a long read of the devices renews its sign-in when it ends half way.**
- The links between remediation tasks and findings in ServiceNow wait for the next run when the findings themselves were not sent completely.
- When Defender asks for a pause while the assets are read, SecurityInsight waits the time Defender names, within a limit.
- When the Top 50 lists take long, the log names the field and the report that cause it.

## v3.1.139 — An attack path ends at something that matters

This is 3.1.138 with the fixes below. Everything listed under 3.1.138, 3.1.137, 3.1.136 and 3.1.135 applies here too.

### Please read before the update

- **Some attack-path findings close after two complete nights, as "Report changed".** They are the ones that ended at a lock on an Azure resource.
  Nothing was solved, and they don't count as fixed. A path to the resource itself stays.

### Fixes

- **fix: a lock is no longer the end of an attack path.** A lock only protects a resource from being changed or deleted by mistake. This holds
  for the reports on stored credentials and on managed identities, as it already did for the other attack-path reports.
- **fix: findings of one asset with a new key no longer hold back other assets.** Only the assets concerned wait for one night. The warning says how
  many wait, and it has its own code, si-cmdb-0705.
- **fix: the Guards page also shows the checks of the asset sync and of the mail job.** Those two jobs didn't record them.
- **When Azure can't read one of our tables for a while, the reports wait for it.** They wait an hour at most, and the job page says so.
- **fix: a long read of the devices renews its sign-in when it ends half way.**
- The links between remediation tasks and findings in ServiceNow now wait for the next run when the findings themselves were not sent completely.
- When Defender asks for a pause while the assets are read, SecurityInsight waits the time Defender names, within a limit.
- When the Top 50 lists take long, the log now names the field and the report that cause it.

## v3.1.138 — A large change waits for a person before it goes to ServiceNow

This is 3.1.137 with the fixes below. Everything listed under 3.1.137, 3.1.136 and 3.1.135 applies here too.

### Please read before the update

- **The first sending of findings to ServiceNow can wait for you, once.** This is so when some of your machines or resources got a new key
  and findings are open in ServiceNow already. They then wait until a SuperAdmin has looked at the numbers and releases them on
  Operations > Guards. The page says whom to ask before you release them. ServiceNow keeps what it has until then, and nothing is lost.
- **The links between tasks and findings wait with the findings.** They go by themselves after the next complete sending of the
  findings. Machines and tasks go on as usual. For some time ServiceNow can show a retired machine with its
  findings still open.
- **You need the web app to release a held sending.** Without it the sending stays held until the web app is installed.

### Fixes

- **fix: a large change in the findings that go to ServiceNow waits for a person.** SecurityInsight counts before the first row how many findings
  will be closed under an old key, and how many will go as new or be opened again. Above the limit, or when a number cannot be read,
  no finding goes out. The Guards page shows both numbers and since when the sending waits.
- **fix: a release counts for one complete sending.** It covers the numbers you saw and a little more. A larger change waits again.
- **fix: a finding that is open under its new key is not called solved under the old one.**
- **fix: a question to Microsoft Defender waits longer when Defender is busy.** Microsoft limits how many questions a tenant can ask each
  minute. A busy moment does not leave a collection incomplete.

## v3.1.137 — An action takes the findings you see, and a changed entry is followed everywhere

This is a security release.

This is 3.1.136 with the fixes below. Everything listed under 3.1.136 and 3.1.135 applies here too.

### Please read before the update

- **The number of attack paths can go down once.** A path on stored credentials that starts at an asset you left out is not listed any more. It is
  closed with the reason that the asset is left out or the report changed, never as solved.
- **A job can get one size larger after the update.** SecurityInsight reads from the log whether a job ran out of memory. Such a job
  can get one size more, which can cost a little more. A size you set in the settings stays.
- **The status report job gets smaller, once.** It goes from 2 CPU and 4 GiB to 1 CPU and 2 GiB when a week of its own numbers shows that this is
  enough. A size you set in the settings or with the tag stays.

### Fixes

- **fix: security improvement.** In the web app.
- **fix: an action on a summary row takes the findings its list counts.** "Apply to all" also compares which findings the page showed, not only
  how many. When the list changed in the meantime, nothing is done and the page says so.
- **fix: what goes to ServiceNow follows an entry that got a new key.** The finding goes on under the new key, and the row under the old key is
  closed as a duplicate that names the new one. Nothing is deleted there.
- **fix: a source without a licence is shown as not known when its earlier numbers could not be read.** It is not counted as done.
- **fix: a job whose container Azure could not start is normally found within half an hour, and started again once.**
- **fix: the summary of attack paths on stored credentials has one line for each group,** also at a large installation.
- **fix: a report on attack paths uses only the map its own version made.** Otherwise it is marked as not complete and keeps its last result.
- **fix: a severity that is too long for its column is left empty and counted.**
- **fix: the history of an asset has no extra line for a program that an earlier version stored in another form.**
- **fix: the setup report no longer calls two short job limits wrong.**
- **fix: setup and the update look through the whole list of jobs to find the database.**
- **fix: a new installation gives the updater its right to give SecurityInsight's own identities their roles.** It is limited to a fixed list of
  roles in the installation's own resource group, and it is read back before setup says it is done.
- **fix: a second press on Save on the Access page says that this is stored already.**

## v3.1.136 — One machine, one list of findings

This is 3.1.135 with the fixes below. Everything listed under 3.1.135 applies here too.

### Please read before the update

- **The number of open findings can go down on the first night.** A finding that was listed twice is listed once. The copy is put away as a
  duplicate. It is not counted as solved, and the record that stays keeps its number, its first date and its history. A double can stay some
  nights longer when a run was not complete.
- **An accepted risk stays with the entry you gave it for.** When SecurityInsight finds out later that two entries are the same machine or the same
  Azure resource, the finding is shown again on the entry that stays. Accept the risk again there.

### Fixes

- **fix: a finding is listed once when two entries turn out to be the same machine or Azure resource.** Before, it could stay open under the old
  entry and open a second time under the entry that stays.
- **fix: the open record of a finding always stays open.** It is never put away for a record that is closed already.
- **fix: a move that was stopped half way is finished by the next run.** A record whose place is taken does not hold back the others.
- **fix: the days a finding was not seen are counted again from the day it moved.** The run that moves a finding never closes it.
- **fix: the run says why a duplicate was not put away.**

## v3.1.135 — Nothing is called solved when it could not be seen, setup says what is not finished, and a mail comes once

This is a security release.

This is 3.1.130 with the fixes below. Everything listed under 3.1.130, 3.1.129, 3.1.128, 3.1.125 and 3.1.122 applies here too.

### Please read before the update
- **A licence must name your company.** An installation with a licence that names no company no longer shows the paid pages. Ask Invardia
  for a licence for your tenant.
- **A connector must have the right address.** When its server sends us on to another server, nothing is sent there and the run says which
  address to put in.
- **Your own exemption can wait for a second person.** This is so where "Requester may approve their own exemption" is stored as Off. If
  you work alone, a SuperAdmin switches it on under Settings > Exemptions.
- **An exemption that is stored under the name of a machine no longer covers a machine that has an id.** Its findings show and count again.
  The run says how many there are; put them right on the page Exemptions.
- **Sending to ServiceNow stops when ServiceNow did not keep the rows we sent.** That is so when our ServiceNow account sees other rows in that
  table, but not ours. The run says so, and the rows go again the next time.
- **A ServiceNow account that may send but not read keeps sending.** The run then says that it was not checked whether the rows arrived. Give
  that account read access to every staging table, and the message ends.
- **An alarm about a held sending to ServiceNow ends only after a sending that could be checked.** Without that read access it stays open. A new
  stop is still shown and mailed, at most one mail a day.
- **A night of which a part failed or is missing is not sent out and not shown.** No tickets are made from it. What was there before stays, the
  run names the part, and the next complete night brings what changed. A later start that wrote nothing does not change that. When the last
  message of a part is late, SecurityInsight waits for it for up to 15 minutes.
- **Many tickets in TOPdesk, Jira and other systems can close on the second complete night.** They are those of findings that were solved
  earlier. When you do not want that yet, switch closing off for that connector before the update.
- **Nothing closes any more on data that was not complete.** In a night with a part missing, more stays open than before. The findings of an
  asset that is only "not seen" stay open too, until the asset retires.
- **Your own ticket system must page the way its connector is set.** When it gives the same tickets again for the next page, or stops before its
  own total, no ticket is made, changed or closed there that night, and the run says what to set. Choose paging "none" when it gives all open
  tickets in one answer.
- **A job that waited for your licence when SecurityInsight was installed, and that you switched off by hand later, is switched on one last time**
  by this update. After that it stays off when you switch it off. To keep it off, remove the tag "si-awaits-licence" from that job in the
  Azure portal before the update, or switch the job off again after it.
- **Expect some new findings, and some that close, on the first nights.** Several reports name more than before, and two name less. See "Fixes:
  reports" below. When you use a ticket connector, new findings give new tickets. Where the daily mail is on, it gives the number.
- **A few findings about sign-ins on vulnerable computers close and open again under the right person.** Their first date starts again.
- **change: an attack path to something without a tier says "tier not known" and counts as tier 2.** Some kinds of
  resources have no tier in SecurityInsight yet. The severity and the score of such a finding can go up without a change at your side. The
  protection score can go down a little for the same reason.
- **change: an administrator who signs in on a computer of which SecurityInsight could not read whether it is open to the internet is listed too.**
  The line says that it is not known. It ends when the computer is read and is not open.
- **change: an app that was made in your own tenant and whose publisher is not verified counts as Medium** while the level of its permissions is
  not known. It stays High when SecurityInsight knows that it has high permissions.
- **change: "Who gets the reports" in Get Started is done when at least one person receives something, or when you choose that nobody does.** If
  you confirmed an empty list earlier, the step is open again until you choose.

### Fixes: new installations, pages and tickets

- **fix: a line that counts several attack paths shows the most critical tier and the highest severity among them.** When one of the tiers is not
  known, the line shows a known tier 0 or 1, or else that the tier is not known.
- **fix: a new installation has SecurityInsight's own list of vulnerability tickets from the first run.** If you removed that list yourself, it
  stays removed.
- **fix: a tenant without Microsoft Defender for Endpoint.** What is not in the tenant is not called missing or not read.
- **fix: a closed ticket is opened again when the same finding is still there and no other ticket carries it.**
- **fix: Save and Retire on a service's page.**
- **fix: the page about Tier 0 assets lists the assets of the last run**, and says "not known yet" when there is no run.
- **change: when the last run was held back and there is no earlier complete one, the pages say so**, with the reason and what an administrator can do.
- **change: a product that your Microsoft licences do not include is shown as "not in this tenant".** That is information, not a warning. Everything
  else is collected and shown as usual.
- **change: your own exemption request says who can decide it**, and no longer counts as waiting for you.
- **change: the home page counts open weaknesses**, not only known vulnerabilities of devices. What the first run found is the starting point and is
  not counted as new.
- **fix: the audit trail says "refused" only for an action that was refused.**
- **fix: an app whose publisher is not verified gets that risk factor once.** The score of such an app can go down a little.
- **fix: an address that does not exist shows a normal page with the menu and a way back.**
- **fix: Get Started.** The command for missing permissions carries the names of your installation, and the mail step shows the filled-in command.
- **fix: a condition without a value is refused** when you check or save a rule.
- **fix: the installer says where to get a script that it asks you to run.**
- **change: the permissions of the directory sync services have a level in the list of permissions.** An app that has one of them can get a higher level.

### Fixes: reports
- **change: what is not known is named.** Reports about people and apps with high rights also list a role or a permission whose level
  SecurityInsight does not know, such as a role you made yourself. The line says that the level is not known. Look at what that role may do.
- **change: the report on apps with a role on something that is open to the internet also counts roles given on the tenant root or a management
  group.** Such a role is one line per app and place, with the number of resources it reaches and the five most serious ones by name.
- **change: the report on multi-tenant apps with high permissions no longer lists Microsoft's own apps**, except
  one that really holds high permissions. The other findings close.
- **change: a finding that closes because its report changed says "report changed".** It is not counted as solved, and the mails and the
  presentation give that number apart.
- **fix: an answer that did not come is not an empty answer.** When the permissions or the owners of an app, or the open ports of an address,
  cannot be read, its findings stay open. When much could not be read in one night, a report keeps its last complete result for a short
  time, and the data quality page says why. A report without an earlier result shows what was read, and names the rest as not known.
- **change: a public address scan that does not answer no longer holds up a run for long.** Addresses that were not asked come first the
  next night.

### Fixes: solved, closed and retired
- **fix: a finding is solved only when it was looked for and not found.** When a source did not answer, gave only a part, or suddenly
  gave nothing, findings and tickets stay open and the run names the source. The same holds when it cannot be checked whether the data
  is good.
- **fix: a finding that your own list, rule or setting leaves out says "left out by" that list, rule or setting**, and no longer solved.
- **fix: an asset retires only when its source was read whole.** Far fewer assets from one source are held, with a mail. When the lower
  number is right, a SuperAdmin accepts it once on the Guards page.
- **change: an Azure subscription that cannot be read is named, and everything else goes on.** The resources we know in it
  stay as they are, however few: none is retired and none of their findings closes. Give SecurityInsight the Reader role back, or release that
  subscription once under Operations > Guards. One that Azure shows as disabled or deleted is left out by itself.
- **change: the last assets of a source that is really empty are taken out.** Its own count has to say twice in a row that nothing is left, or a
  SuperAdmin accepts it under Operations > Guards. A source that was already empty is offered there once. Until then its assets stay.
- **change, stricter: assets we know from a source that gives nothing stay as they are** until its rows come back or a SuperAdmin accepts under
  Operations > Guards that it is empty. The same goes when Microsoft says that you have no licence for that source any more. Before, they
  retired in the CMDB list after their days without being seen, and their findings closed.
  One exception: a source that is not there and that we never counted. The run then says after how many days its assets retire.
- **change, stricter: when Microsoft suddenly says that there is no licence for roles to switch on, people who had such roles keep the role and the
  tier.** The run is partly succeeded and says which licence to check. The roles stay until the licence is back and they can be read again.
- **fix: a Defender for Endpoint subscription that has ended no longer holds every night.** The same goes for an Exposure Graph that is not there.
  The run says so. When that source gave assets before, nothing is taken out, and a SuperAdmin is asked once under Operations > Guards. Until
  then nothing is sent out.
- **change: a computer that you exclude in Microsoft Defender leaves the reports as "left out by the exclusion of this computer in Defender"**, and
  no longer as solved. When it is not known whether Defender excludes it, its findings stay open.
- **change: when far fewer assets come in, you get one mail the first night.** Before, it stood on the Guards page only. The switch for this mail
  is on the Settings page.
- **fix: a value that is too long for the database is named by the run**, and nothing closes from that report that night. In your own report, make
  the value shorter in its query.
- **change: a software task stays open until its report says that its list is whole.**
- **fix: a ticket in TOPdesk, Jira or another system closes when its finding is solved.** It closes after two complete runs without the
  finding. A list of open tickets that names none of ours is not believed, so nothing is opened twice.
- **fix: the list of open tickets in your own ticket system is read to its end.** When Jira, TOPdesk or another system gave fewer tickets a page
  than SecurityInsight asked for, the other open tickets counted as closed there and were opened again.
- **fix: nothing goes to your other systems while it is not known whether the data is good.** A held night says so on the same run.
- **change: a much lower number is accepted only when the source itself says twice that it was read whole, or when a person accepts it.** A
  source that you accepted as empty counts as read whole.
- **fix: a CMDB list that is empty or far too short retires nothing**, however often it comes. A SuperAdmin can accept the shorter list under
  Operations > Guards; an empty one is never accepted. An asset keeps its service, owner and criticality when the list of
  services cannot be read.
- **fix: undoing a run does not open again what somebody at your side closed since.**
- **fix: an asset keeps its department when the tags of its Azure subscription cannot be read.** They are asked for again twice. When that fails
  too, the asset keeps the subscription tags of the last good read, and the run says so. A tag that you took away yourself still goes.
- **fix: a finding about a computer that is open to the internet no longer closes because Defender gave no details that night.** The computer
  keeps "open to the internet" and "excluded" of the last good read for some days, and the run says so. After that it is not known,
  and such a finding stays open until the computer is read again or Defender no longer lists it. A computer that is read and no longer open
  still closes it.
- **fix: closing very many findings at once needs less memory and less time.**
- **fix: when the exclusion lists cannot be read, only the findings they could touch wait.** The rest of the run is written.

### Fixes: runs
- **fix: a stopped run really stops.** A job that did not stop is asked again, and the page says when not all jobs have stopped.
- **fix: a run goes on after one error that passes**, and a job is not started twice when the answer about its start was lost.
- **change: jobs are now sized by the memory they really use.** A job that comes near its limit gets one size more before it runs out, and one
  that stays quiet for seven runs gets one size less. A size you fixed yourself stays.
- **change: new installations start the two small jobs that run all day (the pipeline runner and the heartbeat) with 1 CPU / 2 GiB** instead of
  0.5 CPU / 1 GiB.
- **change: "Run now" starts one run.** A second click within six minutes, or beside a run that is going, starts nothing and says so. A job that
  is switched off can still be started by hand; it stays off.
- **fix: a start that no job took within six minutes no longer starts later.** The page says that it did not start, and you can start it again.
- **fix: a job time that does not exist is refused when you save it.**
- **change: a job in more than one part is held as a whole when far fewer assets come in.** If you chose more than one container for a job
  yourself, switch on Queue-driven scaling under Settings > Schedules & what runs, or set the containers in parallel back to 1.
- **fix: a report from an installation without a database no longer says that a run is going.**
- **fix: the last good collection stays when collecting stands still, or when one kind of collection is switched off.** So do the assets that its
  findings and recommendations name. Other assets that were not seen within the retention time are cleaned up as before.
- **fix: when the AI gives no answer, an asset keeps the tier and type it had last.**

### Fixes
- **fix: support can repair a stuck run, on a signed request.** Only where you allow support to make changes, and only inside an open
  support session. Invardia can restart, stop or start a run, start the updater, clear a lock that was left behind, or change the database by
  one size (S2, S3, S4, S6) between two runs. A database you have pinned keeps its size. Every repair is in the change log with its
  ticket and its reason.
- **fix: a new version with new error messages no longer builds all data again.** The list of messages counted as part of the data model,
  so every new message made the next run build everything.
- **fix: the rebuild of the findings table is planned by the size of the database.** The first estimate was too fast for a small database.
  When no gap between two checks for updates will ever be long enough, the job says so and does not start a rebuild it cannot end.
- **fix: an ordered full run always gets an answer.** When it cannot start (a run is going, an update is being installed, or new runs are
  held), it is refused with the reason.
- **fix: text, numbers and dates in settings keep their value** in every path that reads them.
- **change: the report on apps with a role on something that is open to the internet no longer lists an app that can only read
  through its resource group or subscription.** An app whose only role there is Reader, given from a higher level, leaves the report. Its finding closes. Every
  app with another role stays, whatever the name of that role. Expect fewer findings about identities.
- **fix: what somebody changed in the vulnerability table by hand is written into the history also when that table is large.**
- **fix: a job that ran out of memory gets more memory for its next run also when only the log of Azure says so.**
- **fix: security improvement.**
- **docs: how to remove SecurityInsight.** A new page for both editions, and corrected product pages. The installation on a Windows server,
  which ended with 3.1.112, is no longer offered.

### Fixes: updates and setup
- **fix: an installation follows one update ring, everywhere.** The ring Invardia has on record is written down, and every part asks
  with that one. When Invardia does not answer, the last known ring stays. When there is none on record, the version stays as it is and
  that is said. The Community edition keeps the ring you chose.
- **fix: an update you ask for starts the updater.** Where the name of the updater job was recorded wrongly, no update came. The next
  update corrects the name.
- **fix: setup says what is not finished.** The check at the end names what is missing and what could not be read, with the command that
  goes on. It no longer says that all is well when something could not be checked. It also names a right of your own on the Key Vault
  that stays afterwards.
- **fix: a second installation in the same tenant reads that it gets no key, no updates and no support**, and not that the key will
  come later.
- **fix: the way back from a private network puts everything back.** What was open before is open again, and a job keeps its rights.
  Each right that is given again is named, also in the plan.
- **fix: an update of a private installation switches off a build machine that was left on**, so it no longer costs money.
- **fix: the list of addresses for your firewall is complete.** The data lake of Microsoft Sentinel and Exchange Online are added.
- **change: setup waits up to ten minutes for the updater, and then stops and says so.** Start it again when the other one is done. It also
  stops, and changes nothing, when it cannot read whether an update runs.
- **change: setup ends with "not finished" while a right that was asked for is not given yet.** Give the right and start setup again.
- **change: when an installation moves to another identity, only the roles on our list go with it.** The others are named; give them yourself.
- **change: the setup scripts of the updater, the web app and the jobs keep the version that runs.** Started by hand they repair settings, rights
  and the timer. When the updater, the web app or all jobs are missing, run the install command. The upgrade to Pro needs an updater that is
  there.
- **change: a restore or an undo of several settings is written as a whole, or not at all.** When one of them changed while it waited, nothing is
  written and the message names it. Discard that part and commit the others, or start again.
- **fix: a stopped install shows the line that continues it**, and a message about a newer installed version says what to do for a repair.
- **fix: with updates switched off, templates that did not go in with a security release are tried again.** The Updates page says so until they
  are in.
- **fix: setup stops at once when Azure refuses to show the administrator of the database**, and names the right that is missing.
- **fix: the password for ServiceNow is stored whole from Azure Cloud Shell.** If you set it there before, set it again.
- **fix: an update reads back every right it gives**, and says when a right for sending mail is missing. It takes no right away.

- **fix: setup, an upgrade and an update never change the same jobs at the same time.** The one that comes second waits or says so.
- **fix: an update waits when it cannot see whether a job is running.** After it, only the new version of the web app answers.
- **fix: you get one mail when the job that looks for updates has not run for seven days.** Support hears of it after two days.
- **fix: the updater puts its old image back when the new one does not start.**
- **fix: an update does not switch on again what an administrator switched off.** Setup keeps your job times and the name and roles of your own
  sign-in application.
- **fix: closing the Key Vault of a private installation names the firewall rules of yours that it took out.**

### Fixes: support access
- **change: you see when a support session ended.** The page and the log say when the access was taken away. A lower support level
  counts at once.
- **change: the work of support belongs to a session and its ticket.** Support adds a person or makes a repair in an open session for
  that ticket. When the session or your support level cannot be read, nothing is done and the reason is given.
- **change: taking your consent away is confirmed.** It is read back, and you are told if it did not happen.
- **fix: a long answer to a support question says that it was cut**, and how many rows there were.

### Fixes: licence
- **fix: a licence that could not be read is called unreadable, not missing.** The text also says where a licence comes from.
- **fix: a new licence never makes your installation worse.** One that starts later, or ends sooner than the one in use, is not put in, and
  you read both dates.

### Fixes: mail
- **fix: a mail that was sent does not come again.** When the mail server gave no answer, the page says that it is not known whether the
  mail arrived. An alarm is then sent once more, and so is a digest or report whose job was stopped while it sent it. That mail
  says that it may come twice.
- **fix: one refused address no longer stops the mail for the others.** A mail that waits in a queue is tried again for that address
  only. For the other mails, the email settings page names the address that did not get it.
- **fix: a mail waits when Microsoft is busy or does not accept a new right to send yet.** The email settings page lists which mails
  were not sent and why.
- **fix: the task digest, the department reports and the monthly review go out again** when the mail job starts them. Each person gets
  them once, and people without an address are named.
- **fix: a mail with a long text and a file is no longer refused as too large.**
- **fix: alarms go to the mail address of the SuperAdmins.** They also get a mail when an exemption has no owner any more.
- **fix: switching off the exemption mails stops only those mails.** Sign-in mails still go.

### Fixes: assets, findings and reports
- **fix: one Azure resource is one row.** A resource that both Defender and Azure know is shown once, with what each says of it. Its
  tier, owner, exemptions and tasks stay.
- **fix: two machines with the same name stay two.** Each machine in a finding keeps its own id.
- **fix: the list of proposed assets holds every asset your CMDB does not have**, not only those of tier 0 and 1. The list can be longer
  after this update.
- **fix: your own risk limits and your own number of days for old data count in every job.** Some ratings can change after this update
  when you have set your own limits.
- **fix: a CMDB record that a person chose is shown as pinned.**
- **fix: a column in an Excel file that is sent keeps one type**, so numbers are not mixed with text.
- **fix: the attack path report ends with a reason when Microsoft refuses the question**, instead of asking on for hours.
- **fix: a run you start by hand in place of the scheduled one is named in the log**, with the time of the next run.

- **fix: the reports about people name the right ones.** This is about guests without a second step, service accounts and administrators who
  sign in to a weak machine.
- **fix: a mistake in your own file with rules or services no longer switches off the lines that are right.** The wrong line is named.
- **fix: a clock or a switch is no longer taken for a domain controller because of its name.**
- **change: some tiers change.** An account or app with a role that SecurityInsight does not know goes from tier 3 to tier 2; give your own role
  a tier. A tag on a resource itself wins from the same tag on its group or subscription.
- **change: the attack path reports cover every kind of Azure resource**, so they can list more paths. The report on devices with severe
  weaknesses can show more paths of the highest severity, because a role given directly on a resource counts as well. The paths themselves are not
  new. A machine that only leads to itself is no longer listed there, and neither is a firewall rule of a database server: the server itself is.
- **fix: the reports say how many accounts have no known last sign-in.** These are not called inactive.
- **change: findings of four reports on who can sign in to a device can close once as "Report changed", and open again the same night.** An
  account is now recognised by its own id. Nothing was repaired and nothing new was found.
- **fix: the report on new accounts with a role at the very top looks back 48 hours** instead of 24, so an account made just after a collection
  is listed too.
- **change: without Microsoft Entra's sign-in logs, the four reports on sign-ins of service accounts say that they have no data source**, and how
  to send the logs. Findings they had before stay open until the logs come in, or until an Admin accepts them as empty on the Run reports page.
- **change: without a CMDB, fewer assets are marked as missing in the CMDB**, so some risk scores go down.
- **change: when your file with tier decisions cannot be found, the last known decisions stay.**
- **change: your own columns with a default get that value after the next run.** Remove the default when you do not want it.
- **change: your own report reads its own workspace only.**
- **change: AI is switched on only by you.** An update can only switch it off. Names and addresses of people do not go to the AI service.
- **fix: a weakness on a part of a machine has the owner and the services of that machine.**
- **fix: tags on accounts.** A user without a tag of ours gets the first one, and one user that cannot be read no longer stops the others.

### Fixes: pages
- **fix: what could not be read is "not known", never 0.** This holds for the tier board, the exemptions and the wallboard.
- **fix: a save that ran out of time says that nothing was saved**, and saving without a change writes nothing. A rule or a tag with an
  empty field can be checked and saved.
- **fix: "Release and apply now" starts the job at once.** Before, it waited for the next run.
- **fix: when the database is not set up or does not answer, the page says so and what to do.**
- **change: Settings > Exemptions: only a SuperAdmin switches exemptions without an end on or off.** An exemption without an end is refused
  unless you allow it there.
- **fix: your own exemption is in force at once**, unless you chose that a second person approves it.
- **change: Settings > Guards: a SuperAdmin decides about the safety checks**, and switching them all off asks for a second yes.
- **change: Configuration > Access: one SuperAdmin always stays**, also after an undo or a restore. A role goes only to a person Microsoft
  Entra knows.
- **change: a new job time or a released close waits when the person who asked is no longer on the Access page.** Give the role again, or let
  another SuperAdmin do it.
- **fix: an approver of one department decides the requests of that department.** The menu shows only pages that open for you.
- **fix: a machine that goes to another department is gone from the lists of the first one at once.**
- **change: a request for more than 2,000 ticked findings is refused with both numbers.** Ask in parts, or for all that match a filter.
- **fix: "Apply to all" takes exactly the findings that the list shows**, with every filter and choice of the page. When the list has changed
  since you opened it, nothing is done and you are asked to load it again. The same holds for an exemption that you ask for all of them.
- **change: a page that was opened before the update asks to be loaded again when you press "Apply to all".**
- **change: files have longer names, with the run and the filters.** While new results are copied, a CSV file has one more column that says so.
- **change: findings that came back read "Returned" on What changed.** A saved link that asks for "new" does not show them: save it again with
  "Returned" ticked too.
- **fix: a danger that no source says anything about reads "not known" on the page of an asset**, and no longer "false".
- **fix: the AI tool answers everybody who has a role on the Access page.** Its log also holds a refused question about the settings.
- **fix: a restore writes everything or nothing.** Saving on an old page no longer writes over what somebody else saved in between.
- **fix: an export makes a file only when all of it could be read.** Else the page says what is missing. This also holds for the file of the
  system documentation.
- **fix: a rule for a report that no longer exists is refused**, and no longer set for every report.
- **fix: lists sort severity, rating and effort by what they mean**, and an old link opens with exactly its own filter.
- **fix: an uploaded CMDB file with empty fields does not wipe the values you have**, unless you ask for it.
- **fix: the history of a department shows who created it, who closed it and who was made owner or approver.**

## v3.1.130 — The rebuild of the findings table notices everyone who waits

This is 3.1.129 with two fixes. Everything listed under 3.1.129, 3.1.128, 3.1.125 and 3.1.122 below applies here too.

### Fixes
- **fix: the rebuild of the findings table notices everyone who waits for the table.** Version 3.1.129 stopped the rebuild only when
  reading the table got stuck, and could miss it when only some connections waited or only writing was stuck. Now it stops in those
  cases too, after about a minute. It is undone, and every finding stays as it was.
- **fix: the rebuild starts when there is time for it.** It cannot pause, and it stops when the installation checks for updates. It now
  starts only when it fits before the next check, or waits for a later gap, for a day at most. Where no gap is long enough, it starts
  as before.

## v3.1.129 — The rebuild of the findings table makes way for everything else

This is 3.1.128 with fixes. Everything listed under 3.1.128, 3.1.125 and 3.1.122 below applies here too.

### Fixes
- **fix: the rebuild of the findings table no longer keeps others waiting.** When a run or a page gets no answer from the table for
  about a minute, the rebuild stops and is undone; every finding stays as it was. It tries again another day. The database's own
  upkeep in the background waits behind them too.
- **fix: an update checks every job.** It adds the daily backup of the settings where an installation was made without it, and names
  a job it cannot add. When it could not check at all, the update says so as a fault.
- **fix: the backup of the settings is read back before it counts.** When nothing changed, it points at an earlier copy only while
  that copy is whole; otherwise it makes a new one.
- **fix: a failed read closes no ticket.** When SecurityInsight cannot read which findings were joined with another one, no finding
  counts as gone in that run. Findings of a retired asset still close as retired.
- **fix: support's read-only access includes the settings.** Only where you allow support. A setting holds the name of a secret in
  your Key Vault, never the secret. Who changed a setting is not part of it.

### Prepared, not in use yet
- **A full run on request.** Support will be able to order one full run, signed by Invardia. The installation starts it from its own
  queue, once, and refuses it when your support level is None.

## v3.1.128 — New findings are shown sooner at large installations

This is 3.1.125 with changes for speed and fixes. Everything listed under 3.1.125 and 3.1.122 below applies here too. Versions
3.1.126 and 3.1.127 were not released; all they held is here.

### Improvements
- **New findings are shown before the remediation tasks are ready.** Findings and assets no longer wait for the longest step of the
  run. Until that step is done, the tasks page says which run its tasks are from.
- **Slow steps work side by side.** Linking assets and reading Azure use several lanes at large installations. The results are the
  same.
- **Only what changed is copied to the pages.** A weekly full check confirms that every copied record is correct.
- **The daily ServiceNow check no longer builds every row again.** It uses the longest values noted while the data was sent.

### Fixes
- **fix: an asset keeps its durable id when a source answers only in part.** A second record made earlier is retired as soon as the
  id is known again. One that a person tied something to stays, and the job's log names it.
- **fix: extra columns and lists with several entries come out complete.** An installation with two or more extra columns switched on
  got them empty; now they are filled.
- **fix: a job skips only the part it may not read, and says which permission is missing.** This holds for the collections, asset
  tagging, the privilege catalogue, the Azure recommendations and the configuration backup. What was stored before stays.
- **fix: what could not be read is said as unknown, never as "nothing found".** Where a whole part is missing, the run is marked as
  partial and nothing is closed because of it. Where a single rule could not be read, the run names it and uses the rest. The
  verification checks for Azure are "not checked" when no subscription can be read.
- **fix: an update gives the permissions it needs before it builds anything, and reads them back.** Where it may not give one, it
  names it. A permission SecurityInsight already has in Azure is never taken away or made smaller by an update. In its own database the
  engine keeps its limits: they are on tables it does not change.
- **fix: SecurityInsight keeps the identities it uses now.** The change to the new standard names waits until every permission is copied
  with it. The permission check looks at the identities the jobs really use.
- **fix: an update never changes the support access you have set.** An answer it cannot read changes
  nothing. Where you allowed support in the Invardia portal after the installation, the next update makes what that needs in the
  database.
- **fix: creating a service and approving an exemption always work**, also where SecurityInsight's web app has only its own permissions.
- **fix: asset tagging takes the start you asked for, and records a start that was skipped.** The update gives it what that needs in the
  database.
- **fix: setup calls a permission given only when it reads back.** When another person goes on with an installation, setup says at the
  start what that person may not change and who can. At the end it takes back the temporary Key Vault access of the
  person who finishes, and names anybody else who still has it.
- **fix: setup brings every job to the version it installs.** Two of them could stay on the version before.
- **fix: a new installation has every column in the pages' tables from the start.** Until now three columns came with the first update.
  No page showed them, so nothing was missing on a page.
- **fix: a request that waits says why.**
- **fix: the reports' look-ups work also where their compiled part cannot be built.** They then use more memory.
- **fix: an update that waits for a run is installed before the next run starts.** This also holds where a run takes many hours.
  A running run is never stopped for an update. An update that meets the updating of the pages after a run waits and is tried again
  instead of being given up.
- **fix: Settings > Updates says why an update is held or waits.** It names the settings that differ when that is the reason, who
  acts and what happens next. The installation keeps running the version it has.
- **fix: an update checks first and builds after.** It checks where the installation's parts are, its container registry and its own
  templates before it builds anything. Updates you start yourself refresh the default templates too.
- **fix: an update that was interrupted is finished by the next run.** Only the missing parts are done.
- **fix: the clean-up of older collections is lighter.** The table with your findings is rebuilt in the hours when nothing runs, when
  there is enough time for it. The rebuild stops for an update or a run. A table above 40 GB is not rebuilt. An unfinished
  copy of a larger table is removed in the first quiet time, and its space is free again. Without the rebuild older collections are
  removed as today.
- **fix: the install command can be run again during an identity change.** It keeps the identities in use, and says up front how many
  times it asks you to sign in.
- **fix: the settings and Pro upgrade commands say when the installation has to be updated first.**
- **fix: running the setup again brings an older updater to the release of the setup.** A newer one is never moved back.
- **fix: a support request to add a person is recorded and carried out in one step.** It is answered also after an interruption.
- **fix: the support read gets its rights without the database administrator group.**
- **fix: a Community installation that is not connected to Invardia does not send its install key for support access.** Support
  access that is already set stays as it is. A change of it in the Invardia portal, None included, reaches the
  installation once it is connected.
- **fix: a licence that can't be read just now is said as that, never as "needs Pro".** Settings > Updates says why the install key was refused.
- **fix: your own risk index changes are all kept.** Where two name the same row, the update says which one is used.
- **fix: run reports that could not be delivered are sent again later.**
- **fix: a department or governance mail says "not known" where a report without a result leaves a figure open.** It could be blank.

## v3.1.125 — At large installations, the check for unchanged remediation tasks no longer takes many hours

This is 3.1.122 with two fixes. Everything listed under 3.1.122 below applies here too. Versions 3.1.123 and 3.1.124 were not
released.

### Fixes
- **fix: faster check for unchanged remediation tasks.** At installations with millions of findings, the step that checks which
  remediation tasks are unchanged could take minutes on one day and many hours on another. It now reads the data a fixed number
  of times and keeps the same tasks.
- **fix: the page about running jobs keeps showing progress in a very long run.** After about a day, a run that was still
  working could look as if it had stopped. Its sign of progress now goes on until the run ends.

A run that is working when the update arrives is not stopped. The new version starts with the next run, and that
first run works out all remediation tasks again.

## v3.1.122 — Large reports complete, and honest figures when a report is missing

This is 3.1.121 with fixes and three improvements. Everything listed under 3.1.121 below applies here too.

### Changed
- **The web app of a new installation runs on demand.** It starts when somebody opens it, and the price estimate follows.
  Existing installations keep their choice.
- **The licence and your own certificate show their end date in the Key Vault.** The licence gets the end of its last grace day,
  the certificate its own end date. A secret that has no end gets no date. If you set an end date on a credential you saved
  yourself, SecurityInsight keeps it and reminds you in the web app from 30 days ahead.
- **A saved change waits while Microsoft's sign-in keys cannot be read.** It is checked again by itself, and the page says why
  no new run starts. SecurityInsight sends a mail when a change waits long or is refused.

### Fixes
- **fix: large device and identity reports are read in smaller parts.** A request that is larger than Microsoft Defender
  accepts is divided, and a part that cannot be read is named.
- **fix: the detailed report of Azure recommendations works at very large installations.** SecurityInsight accounts for every
  recommendation, and only then the report counts as complete.
- **fix: the reports about many Global Administrators read only the people who hold the role.**
- **fix: the reports about sign-ins to internet-exposed devices read only those devices.** Where one device belongs to two
  assets, the report can now show a row for each.
- **fix: every report that is read in parts is compared with its source.** If that is not possible, the report says so, and
  no finding is closed on it.
- **fix: the score and the counts say when a report has no result yet.** A score reads "at most", a count "at least", and the
  missing report is named. Such a day is not compared with a day that has every report.
- **fix: every page and file names a report that is not from the last run, with its date.**
- **fix: the Risk Analysis mail names each report that was not completed and the date of its last complete result.**
- **fix: a job that did not run because of the licence says so.** It is shown as "Did not run" with the reason.
- **fix: an installed Pro licence counts at an installation that is not connected to Invardia.** A Community installation with
  a valid Pro licence for its tenant becomes Pro.
- **fix: a licence that cannot be read for a moment is "not known".** Updates go on, and the next run asks again.
- **fix: only the identities that send mail get the right to send mail.** Rights given earlier are named, not removed.

### Known
- **Some summary reports can still be not complete at very large installations.** These are attack path summaries, the summary of
  Azure recommendations and the summary of Defender recommendations. They are shown as not complete, with the reason.

## v3.1.121 — Clean-up, background reads and mails that finish, and Microsoft's image updates for every part of a new installation

This is 3.1.119 with fixes only. Everything listed under 3.1.119, 3.1.117, 3.1.116 and 3.1.115 below applies here too.

### Fixes
- **fix: older software evidence is cleaned up every night.** A clean-up takes at most about ten minutes; what is left goes
  with the next nights. The evidence of devices that are still read stays.
- **fix: the daily vulnerability mail carries its PDF.** The mail and its PDF show the same content.
- **fix: the background reads finish their work.** The reads of sign-in methods, people searches and group names now reach the
  database when the regular health check starts them.
- **fix: the key that protects secrets you paste in the web app is renewed every year.** The update does it by itself, and
  SecurityInsight says so 90 days ahead if a renewal is late. Secrets that wait to be stored are kept.
- **fix: the update keeps its record of the database setup complete.** This also holds for an installation that has been
  running for a long time.
- **fix: every part of a new installation gets the updates of Microsoft's images.** Setup now ends by labelling every app and
  job with the version it runs. A label that cannot be written is named with what to do; the installation still finishes.
- **fix: fewer updates are held when settings move to the database.** The same value written in two ways, or a standard value
  that only some jobs carry, no longer counts as a difference. A real difference still holds the update.
- **fix: removing your own certificate authority is done in a safe order.** The certificate is taken off every app and job,
  then the stored copy is switched off, and the removal is reported as done only when everything is read back. If a step
  fails, the script names the apps that are without the certificate and the exact command to run again.
- **fix: setup goes on while Azure is still registering a service.** It waits longer where Azure needs it and says what it
  waits for. Setting up the web app also goes on when a role assignment is already there. A refusal from Azure still stops it.
- **fix: large identity reports are checked before they are used.** When such a report is read in several parts, it is
  compared with its source. If the two differ, the report keeps its last complete result and is shown as not complete.
  Such a report can show more rows than before. A finding that was closed can open again.

## v3.1.119 — The update checks more of the installation's own setup

This is 3.1.117 with one change to the update. Everything listed under 3.1.117, 3.1.116 and 3.1.115 below applies here too.

### Fixes
- **fix: an update checks more of the installation's own Azure setup, corrects it where needed and says in the update
  report what it found.** Where something could not be read, the report says so, and the next update checks it again.

## v3.1.117 — Microsoft's newest .NET images

This is 3.1.116 on Microsoft's newest .NET images, with no other change. Everything listed under 3.1.116 and 3.1.115 below
applies here too.

### Fixes
- **fix: SecurityInsight is built on Microsoft's .NET SDK 10.0.405 image of 24 December 2026.** An installation that already
  runs this image keeps it when it updates.

## v3.1.116 — Community installations update themselves; one daily health report

This is 3.1.115 with two fixes. Everything listed under 3.1.115 below applies here too.

### Fixes
- **fix: a Community installation updates itself from the first day.** An installation made with this version finds and installs
  new versions by itself. For a Community installation made with version 3.1.115 or older, run the install command from the
  SecurityInsight website once more; from then on it updates itself. Settings and data are kept.
- **fix: the daily health report goes to Invardia once a day.** An installation that is connected to Invardia sends one health
  report a day at the end of a run, also when many jobs run that day. A run that stopped at its start checks sends its own run
  report only, so Invardia support sees sooner that something needs attention. What the report holds has not changed.

## v3.1.115 — Updates that never leave your jobs without settings, and an installer that resumes where it stopped

This update also brings everything listed under 3.1.114 and 3.1.112 below: tighter rights for Invardia support and the updater, and your settings in your installation's database with their history. 3.1.113 was not released.

### Action needed
- **If an update is held, your installation keeps running its version.** The update moves your settings into the database before
  any job gets the new version and compares every value; if one would change, it is held. An installation that is connected to
  Invardia needs nothing from you: Invardia support puts it right. If yours is not connected, send the update log to support.
  Setup scripts and your own configuration files: see "Action needed" under 3.1.112.

### Fixes
- **fix: the version you run keeps working until the new one has taken over.** Settings that only the new version knows are
  kept with the update's own record until your jobs and the updater run it, and are written to your settings then. An update
  that is held, fails or is stopped half way leaves your jobs running, and the next update goes on from there.
- **fix: a rollback keeps every setting you made.** When your installation goes back to 3.1.111, settings that version does
  not know -- also those you set yourself -- are kept aside with their value, who set them and when. The next update puts your
  values back, and the change history names who set them. If a setting cannot be kept aside, the rollback is not started and says which setting it is.
- **fix: the installer keeps each installation's answers and progress apart.** They are saved per tenant and subscription, so
  resuming always continues the right installation; one that belongs to another tenant, subscription or resource group is
  refused before anything is written. For a second installation in the same subscription, give it its own `-InstallId`.
- **fix: when a region has no capacity, the installer says so and how to go on.** You get a plain message and a ready line to
  run: try again later, or continue in another region with `-Resume -Location <region>`. What is already made stays where it
  is. An installation with private networking stays in the region of its virtual network.
- **fix: Run now and Stop work in the web app of a new installation.** The installer now sets up the queue that carries these
  requests. Did you first install 3.1.111 or later, and do the buttons do nothing? Then download the installer again and run
  your install command without `-Resume`; they work after the updater's next run. Always use the newly downloaded installer
  for this, not the copy you installed with. If the installation is older, or uses the ServiceNow job, write to support first.
- **fix: running the install command again on a finished installation keeps its identities and its automatic updates.**
  Does the installation have extra identities from an earlier run? Then run the new installer once, without `-Resume`: the
  jobs use the right identity again, and the installer lists the extra ones and says which ones an administrator should
  delete. At its end the installer checks that the automatic updates really run.

## v3.1.114 — Tighter rights for Invardia and the updater, and a clean SQL vulnerability assessment

This update also brings everything listed under 3.1.112 below, which was not released on its own: your settings move into your installation's database with their history, and the action needed there applies.

3.1.113 was not released; its changes ship in this release and are listed here.

### Security
- **security: support level None in the Invardia portal now means no Invardia access at all.** The Invardia Support app's
  read-only database user and the support read's database user are removed from every SecurityInsight database at the updater's next
  full run after the change (not within minutes), and nothing makes them again while the level is None; the support query then says "not used" and raises no alert. Setting the level
  back makes them again. Your own administrators' access is never changed.
- **security: the updater's rights are checked at the scope they are approved for.** A right it holds above your
  installation's resource group (the subscription or a management group) is reported as wider than approved, and it is never
  copied when an identity moves to its standard name. A role assignment the updater may not remove is named once in its log,
  with what it is and where it sits. The security review pack now lists the updater's role-assignment right and says plainly
  that the release signature the updater checks is today's boundary.
- **security: a held set is released only by a SuperAdmin on Operations > Guards (safety checks).** The command-line release
  options of the vulnerability connector, the CMDB hand-off and the asset properties job now only apply a release given there
  (who released it, why, and the plan they saw are kept); a set that is still held is refused, said in the job log and
  recorded on the audit trail. Invardia support's acceptance of a guard no longer releases held sets either.
- **security: Microsoft Defender's SQL vulnerability assessment no longer flags SecurityInsight's own database access.** The
  checks for database owners, members of high-impact database roles and signed procedures listed the access SecurityInsight
  gives itself by design. Each installation now records which database access it gave, and the updater accepts exactly those
  rows in Defender's baseline -- only when Defender's latest scan, the database and the record all agree. Anything else stays
  a finding: an extra database owner, or access an earlier version gave that this version no longer gives. Access that is
  removed comes out of the baseline again. Nothing is recorded while an Invardia support session is open, a baseline you set
  yourself is left as it is, and every change is on the audit trail.

### Fixes
- **fix: an update to this version moves your settings into the database without stopping on settings that the Risk
  Analysis jobs carried differently.** Where a Risk Analysis job carried another value than the setting you stored, or than
  its other Risk Analysis jobs, the update now keeps the value your installation really ran with and goes on, instead of
  holding. Nothing changes in how your jobs run. A value set on purpose on a job, over a stored setting, still holds the
  update until support has looked at it. If your installation is not connected to Invardia and its update waits for this
  reason, the update log now says so plainly and tells you where to get help.
- **fix: an update never stops a running collection run, also when Invardia support starts it at once.** An update ordered
  for your installation goes first but waits for the run that is going: no new run starts and runs that have not started yet
  are cancelled, the running run finishes, and the update is installed right after it, followed by one full run. If the run
  is still going after the update's waiting time, the update says "not updated: still running" and tries again at its next
  check, every 15 minutes, until it is in.
- **fix: the daily setup report measures Log Analytics ingestion also while a long step runs.** A step that ran longer than
  six hours left the ingestion check "not measured"; it now measures the delay from the jobs' own log lines when no step has
  ended in the last six hours, and says "not measured" only when nothing of SecurityInsight reached the workspace in that time.

### Changed
- **A release waits when a step of its proof run did not run.** Before a release goes past the first update ring, every step
  that normally runs is compared with the proof run; a step that could have run and did not now holds the release just like
  a step that got slower.
## v3.1.112 — Your settings live in your installation's database, with their history

### Action needed
- **Install only with the guided install.** The guided install (the two lines at the top of this page, Install-SecurityInsight)
  is now the only way to install SecurityInsight. The unattended setup (Setup-SecurityInsight-Unattended) and the local
  setup wizard are retired: they made no database, and every installation has one. A server (VM or Azure Arc) installation
  is no longer offered -- every SecurityInsight 3 installation runs as Azure Container Apps jobs.
- **If a setup script stops on a value "set by code".** The first time you run a setup script of this version, it moves the
  settings in your own configuration files into the database and keeps each file read-only as `<name>.imported`. A line
  that sets a value by code (a Key Vault read, a condition, a calculation) cannot be moved as it is: the script compares
  the value it gives with the database's, and when they differ it stops (exit code 2) and names the setting, the file and
  the line. Do one of these, then run the script again: set the value on the Settings page of the web app, or with
  `setup\Set-SIProSetting.ps1` (it is never stopped by this check), or remove that line from the file. A value that already
  matches the database is only noted.

### Changed
- **Your settings live only in your installation's database, with their history.** Every job, the updater, the web app
  and every setup script read the settings from the installation's database and write them there -- never from or to a
  settings file, a value copied onto a job, or a resource group tag. Each job is told where its database and Key Vault
  are, and stops with one clear line when it does not know them. The values your jobs ran with until now stay on them,
  unread, so a rollback to 3.1.111 still works; a later version takes them off. Every setting, configuration document, override
  and connector keeps every earlier version, and each change records who made it and why.
  The history starts after the database setup job's next run (it runs with every update).
- **The update holds rather than mix old and new settings.** Before any job gets this version, the update stores each setting
  the database did not have yet (a setting you changed in the web app is never touched) and compares every value before and
  after. If one value would change, or the database or the jobs cannot be read, the update is held: nothing changes and your
  installation keeps its version. A connected installation needs nothing from you: Invardia support gets the names and puts it
  right. If yours is not connected, send the update log to support. The next nightly update goes on by itself.
  Once your settings are in the database this step never runs again, so a later change on the Settings page always stands.
- **Your installation's wiring is kept.** The identity ledger and the web app's sign-in app are kept as your installation's own
  record, and the vulnerability close-loop's target as its connector, with the mode it ran with: a close-loop that only planned
  still only plans, and an installation without a close-loop target gets no connector.
- **The update ring, the updater's switches and your acceptances come from the database.** A ring, a block or a switch left
  on the updater job no longer counts: the ring is the one recorded for your installation (Settings > Update ring), and the
  ring the updater job carried is recorded as that ring once, so nothing moves, and a ring you choose later is never put
  back. A release that needs a manual step is
  accepted on Settings > Updates ("The manual step is done"), with your name recorded; a template change on the Template
  releases page.
- **The edition and the connection to Invardia are decided by your installation's own record.** The edition is recorded
  once, from a valid Pro licence for your tenant first, then what the installation was set up as; a valid Pro licence for
  your tenant moves a Community installation to Pro (recorded in the audit trail), never back, and a setup script records
  Pro only with such a licence. A Pro installation is always connected to Invardia; a Community installation exactly as
  its "Connect this install to Invardia" answer says -- the answer your installation gave is kept, and the updater
  follows it too.
- **A switch that can silence a check is always on record.** Switching off a guard, a guard's mail, Pro updates or another
  check is saved at once and is now also an entry in the audit trail (who, when, the old and the new value), whoever
  makes the change and however, and an alert line in the log. If such a switch cannot be read, its safe value applies.

- **No block on settings writes; every change of a check's switch is audited.** Settings are written through one
  procedure, but nothing is blocked: a change of a check's switch is recorded in the audit trail and raises an alert,
  also when it is made straight in the database.
- **Rolling back to 3.1.111.** A rollback to 3.1.111 is supported: 3.1.111's web app writes settings straight into the
  database, which keeps working. To roll back by hand, roll back the images.

### Security
- **security: the audit trail keeps a value hidden even when it only looks hidden.** A value that merely starts like the
  trail's own "(hidden ...)" mark is now hidden again; only the exact marks the trail writes itself pass unchanged.
- **security: settings and their audit record are protected further.** Only the updater, the web app and setup write a
  setting, every change of a check's switch is on the audit record, and a secret setting keeps only the name of its
  Key Vault secret.

### Fixes
- **fix: running the install again keeps everything you changed in the web app.** Besides settings, your exclusions,
  weights, tier rules, template overrides and connectors changed in the web app are kept and listed.
- **fix: a Community installation is no longer named Pro because it has a database.** The edition chosen at install decides
  the edition in mails, in the status reports to Invardia and in the one-time notices.
- **fix: Risk Analysis uses the Community default again on a Community installation.** Without your own choice of report
  agreement mode, the Summary report shows the Detailed report's key figures again. To keep each report's own figures, set
  "AI summary mode" to PerReport on the Settings page.

## v3.1.111 — Security update: keys and passwords stay in your Key Vault, and nothing private is written to disk or logs

### Action needed
- **If you entered a mail (SMTP) password, an Azure OpenAI key or a Shodan key in the setup wizard, change (rotate) those
  values.** Older versions kept them as text in the configuration file. From this version the wizard keeps them only in your
  Key Vault; after you rotate a value, store the new one there. Then delete the old backup files of the configuration file
  (`SecurityInsight.custom.ps1.bak.*` next to it) that earlier versions made: they can still hold the old values.

### Security
- **security: the setup wizard keeps the mail password and the Azure OpenAI and Shodan keys only in your Key Vault.** It stores
  each one in the install's Key Vault and the configuration file reads it from there; the value is no longer written into
  the file or shown on screen. Every backup SecurityInsight makes of the configuration file leaves these values out. When you
  run setup again, a configuration file that still holds one of them as text gets a warning naming the setting: move it to
  Key Vault and rotate it. A normal update does not check the file and gives no such warning. On a VM or Azure Arc install
  whose Key Vault already existed, run `setup\Grant-SIIdentity.ps1 -KeyVaultName <your vault>` once, so the engines can read
  these keys.
- **security: AI requests are never saved to disk.** The setting that saved each AI request, with the asset data in it, to the
  temp folder is gone; a value left for it is ignored. An old `si-ai-dumps` folder in the temp folder can be deleted.
- **security: the asset collections no longer write JSON or Excel files.** Nothing read them, and they put tenant data in the
  temp folder. A collection that still lists them says "not written: file outputs are not kept"; the collected records go
  to the database (and to Log Analytics) as before. Folders earlier versions left behind are removed after two days. The
  Risk Analysis report's downloaded copy of the shared key figures is removed too, also when the download fails half way.
- **security: the audit trail records a value only for fields known to be safe.** Every other value -- in the web app's
  changes, exports and actions, and in the jobs' own records -- is kept hidden and shows only its length. Who changed what,
  and when, is recorded as before. The same rule now decides what the one-time settings notice after an upgrade and the
  deviation report show.
- **security: the configuration snapshot in the logs folder shows values only for SecurityInsight's own non-secret
  settings.** Every other value -- a licence, a key, a connection string, anything a configuration file adds -- is hidden and
  shows only its length. Every setting is still listed with the file that set it.
- **security: the web app's library for reading YAML (YamlDotNet) is at version 18.1.2**, with its maker's latest security
  fix.

### Fixes
- **fix: the settings import keeps a setting you changed in the web app.** Running the install again (or the settings
  import) no longer overwrites a setting that was changed in the web app since it was imported -- also one reset to its
  default there: the web app's value (or the default) stays, and the import lists each one with both values and who changed
  it. A setting that already has the file's value is not written again, so a re-run changes nothing. One gap remains: a
  setting saved in the web app during the few seconds the import is writing can still be overwritten -- avoid changing
  settings while the install runs.

### Changed
- **The Azure OpenAI key has one Key Vault secret name.** Setup, the web app and the update store it as `SI-OpenAI-Key`. An
  install whose vault still holds it under the older name `OpenAI-ApiKey` keeps working: that name is still read, and
  nothing is copied or changed in your vault.
- **Documentation: every install, Community included, has its own database.** The design notes and two setup messages no
  longer say that the Community edition has none.

## v3.1.110 — Invardia sees what is open, the database gets room

### Fixes
- **fix: the database is quieter after the nightly run.** The clean-up of old data now spreads itself over the time before
  the next run instead of working flat out, so the database keeps room for the web app. It still finishes well before the
  next run, and goes at full pace whenever it has to.
- **fix: two starts that asked for the same run while it waited are both remembered.** The run still runs once, and if Azure
  moves the second start to another machine later, that start finds the run it was served by and does not queue it again.
- **fix: a support-access check that cannot finish is reported.** When SecurityInsight cannot confirm on three nightly
  updates in a row that Invardia support can put a support request on your install's queue, it reports the same warning as
  a missing right. The update itself never fails on it.

### Changed
- **The heartbeat tells Invardia which problems are open at your install, and whether that list is complete.** Each open
  problem comes with its published code, its title, how serious it is and since when it holds. The list counts as complete
  only when SecurityInsight could read everything it judges the problems from, so a problem missing from it is solved only
  then.
- **The daily setup report also carries your install's links** (the web app and the MCP server), the same links the
  heartbeat already sends.
- **A new install gives every SecurityInsight identity its standard name (id-si-engine, id-si-web, id-si-mcp,
  id-si-updater, id-si-tagging); an existing install keeps the identities it has.** No shipped default names an earlier
  identity any more: setup and the support scripts find the install's own identity by its role, every update records the
  identity each part signs in as, and the Get Started permission fix shows your install's own asset tagging identity (or
  says it is not known) instead of an earlier default name. Where a part already runs, setup uses the identity that part
  signs in as. Nothing is renamed and no right changes; a new install, or one where none of the known names exists, gets
  the standard name (the standard names decision of 2026-11-09).
- **The documentation describes the support sessions list on the Access page, a run that Azure moves to another machine,
  the last report when reports to Invardia are switched off, and what the status report carries** (the configuration
  backup, the settings changed, the requests waiting in the run queue, the open problems and the links), and the daily setup
  report.

## v3.1.109 — One start, one run, to the very end

### Fixes
- **fix: a run that was started once is run once, also when Azure moves it to another machine in its last seconds.** Every
  start now remembers which start asked for it; a moved start that finds its own request closes it and does not queue it again.
- **fix: a support request is read exactly as Invardia sends it.** The support read takes the request on its queue as it
  is; a request in any other form is refused and never answered.

### Changed
- **Invardia support can compare the endpoint findings of two collections.** With your consent, support can read
  per device the findings and the Critical findings in two collections, how they changed, and a total. It can also read the
  list of collections to choose them from. This is read only, and you see every support read in the app.
- **SecurityInsight checks at every update that Invardia support can put a support request on your install's queue**
  when you allowed support access, and reports it as a warning when it cannot. The update itself never fails on it.
- **The heartbeat tells Invardia which requests wait in the run queue:** what each one runs, when it was asked for, and
  who asked as a kind (a person, Invardia support, an update or the schedule), never a person's name.
- **The web app's speed tests now measure with the database statistics an installation has**: they refresh statistics
  the same way the product does after a run, never by hand.

## v3.1.108 — One start, one run

### Fixes
- **fix: when Azure moves a running run to another machine, the run goes on there and is no longer started a second
  time.** The moved run sees that its own start was already taken and closes that start instead of queueing it again.

### Changed
- **The Update and Operations pages say exactly when an update starts:** a security release is found by the check every
  15 minutes, which starts the update at once; any other release comes with the twice-daily update, and an update that waited for a
  running run starts within about five minutes after that run has ended. The Operations page also names the image update job's own report and the settings it reads.
- **SecurityInsight's release tools stop when Invardia reports that it could not read the release's review list**,
  and say which parts of the release had already gone out.
- **The speed measurements in SecurityInsight's own tests refresh database statistics the same way the product does.**
## v3.1.107 — Runs finish and are shown, and every report is true

### Fixes
- **fix: a run that is still writing the pages' data is no longer reported as failed**, and the daily mail and the
  verification no longer wait for that writing. The writing itself is up to about five times faster while nobody uses the
  web app; it still gives way to people and to SecurityInsight's own small jobs.
- **fix: a run whose only shortfall is reports that could not be completed is shown as the trusted run.** Each such report
  says plainly that it is not complete in this run and shows its last complete result where one exists; nothing of it is closed.
- **fix: one refused database sign-in no longer stops a run.** The run's record is saved again, and a run that is picked up
  again reads how each step really ended.
- **fix: a report no longer runs out of memory because of the report before it,** and is tried once more when it does.
  A Microsoft service that is short of memory is tried again and reported as such, never as a fault in the report.
- **fix: two reports about missing CVEs no longer fail every night for a new customer whose Defender has no devices yet;**
  they say that there is no data yet.
- **fix: the update job no longer reports "changed outside SecurityInsight" right after its own update.**
- **fix: every update is reported to Invardia to its end**, also when Invardia's server is slow, without storing any token.

### Changed
- **Security releases from Invardia install also where Pro updates from Invardia are switched off.** Feature and fix
  releases still wait while the switch is off; a hold, a release that needs a manual step and a stopped update job always
  win; Microsoft's security images install in any case.
- **SecurityInsight's own alarm mails are checked again right before they are sent** and are not sent when no longer true.
- **The heartbeat tells Invardia the age of the last settings backup and how many settings changed**, and a customer who
  switches reports to Invardia off sends one last report, then nothing; the setting says so beside the switch.
- **The numbers sent to Invardia include users that exist only in the local Active Directory and all Entra devices.**
- **The Access page lists every support session that was opened**, with who asked, when, the level and the ticket.
## v3.1.106 — SecurityInsight reports what really happened, and counts devices right

### Fixes
- **fix: an update that ended well is reported to Invardia as ended well, every time**, and every report of an update is sent,
  also the ones after the first.
- **fix: a note made during an update that went well is reported as a warning, never as a failed update.** One update gives
  one report, also when it noted several things, and "rolled back" is said only when the previous version really runs again.
- **fix: a report to Invardia that gets no answer is tried again, at most two minutes per update**, and the end of an update is
  reported also when a report in between was lost; the next update run closes one that could not be reported.
- **fix: an update that waits says so, since when and for which pipeline run**, and warns when it has not started 30 minutes
  after that run ended (si-upd-0826).
- **fix: a pipeline run stopped from outside is reported** (si-flow-1224), and a lasting problem is reported once a day instead
  of at every check.
- **fix: the licence device count counts each device on the date Defender, Intune or Entra last saw it**, only from a complete
  run, so a device seen in the last 30 days stays counted and the number is steady from day to day. Until the first
  complete run, and when Defender could not be read, the number is shown as not counted yet, with the reason.
- **fix: the counts of service principals and Azure resources are sent also by an installation without Defender devices.**
- **fix: ServiceNow: vulnerable items and tasks of disabled accounts and devices are no longer created or changed**; those
  already in ServiceNow stay as they are. When SecurityInsight cannot read which accounts are disabled, it sends nothing to
  ServiceNow in that run and says so. A full resend runs once, not at every run.
- **fix: a pipeline run started again from one of its steps is shown in the web app when it completes the run before it.**

## v3.1.105 — An update that waits for a running pipeline starts when the pipeline has ended

### Fixes
- **fix: an update that waited for a running pipeline starts within about five minutes after the pipeline has ended.** It could
  stay waiting until the next update time, 08:30 or 18:30 local time.
- **fix: a short download failure, or one failed job run, no longer ends an image update for good.** The job tries again by
  itself and goes back to the previous image only when the new one fails again.
- **fix: an installation that is moved to another update ring takes that ring's newest release.** It keeps its version when the
  ring is still on an older one, and it is never moved back by the change.
- **fix: an installation whose update job cannot run the image updates shows a warning** (si-upd-0825), with what to do.

### Changed
- **The job that installs Microsoft's newest images reports its own status to Invardia**, every 15 minutes. It reads the setting
  for reports to Invardia at every run: switched off, or not readable, it sends nothing.
## v3.1.104 — Security releases install within about 15 minutes, and the web app's sign-in library is up to date

### Security
- **security: a release marked as a security release is installed at the next 15-minute check.** It waits for a pipeline that
  runs and installs between two runs; a release on hold stays on hold. Every other release keeps its update times, 08:30 and
  18:30 local time. Where you switched *Pro updates from Invardia* off, nothing is installed in this version; from 3.1.107 a security release is installed also then (see v3.1.107).
- **security: the web app's sign-in library (Microsoft.Identity.Web) has Microsoft's latest security fix**, and every release is
  checked for packages with a known security finding before it ships.
- **security: a support request that is refused when it arrives is written to the audit trail**, with the reason.

### Fixes
- **fix: the check for far fewer assets than usual compares with the assets the last complete run saw.** Short-lived
  resources that are already gone no longer hold the clean-up of old assets back.
- **fix: a slow answer from Invardia no longer removes details from the status report.** The report waits longer, is sent
  again in full, and says when updates are held at the installation and why.
- **fix: paused index builds are in the status report again.**
- **fix: the clean-up of old images reads what runs once more right before it deletes.**
- **fix: the 15-minute jobs start at a random second of the first minute**, so not every installation asks at once.
- **fix: the support access page in the web app says what the website says:** a person in your company runs the installer.

## v3.1.103 — Security image updates are no longer undone while a check waits, and rights checks only warn

### Security
- **security: a new result of an image update is in the status report to Invardia within about 15 minutes**, no longer only
  at the next half hour.
- **security: a new image is not undone only because no run has finished on it yet.** The new image stays, and the next
  check reads it again.
- **security: the image update job also moves its own image to Microsoft's newest one**, last, after every other part; if
  its new image fails, it goes back to the released one.
- **security: a rights check only warns.** It never holds an image update or a release.
- **security: your installation registers its support read access with Invardia on every update run**, not only when a new
  version is installed.
- **security: a support change request that the update refuses to carry out is written to the audit trail**, with the
  reason.

### Fixes
- **fix: warnings from an update reach Invardia as warnings with their code**, not as failed updates.

## v3.1.102 — Invardia Support can add a person again when earlier support sessions are on record

### Fixes
- **fix: a support add-person request inside an open support session is carried out again.** At installations with more
  than one support session on record, the update read the session record one level too deep, saw no open session and
  refused the request. It now finds the open session; the checks themselves are unchanged.

## v3.1.101 — Microsoft's security image updates are confirmed reliably and no longer undone

### Security
- **security: a new Microsoft image is no longer put back to the earlier one.** At some installations the 15-minute check
  waited for the image update to end, so the new image was not confirmed in time and was undone. The check no longer waits,
  and the image update now allows 60 minutes to confirm a new image.

## v3.1.99 — Security update: Microsoft's .NET 10.0.405 SDK image of 17 December 2026; new Microsoft images within 15 minutes

### Security
- **security: SecurityInsight is rebuilt with Microsoft's .NET 10.0.405 SDK image of 17 December 2026** (the deployment
  check's runtime image is the .NET 10.0.16 one of the same day).
- **security: a new Microsoft image reaches your installation within 15 minutes.** Your installation checks every 15 minutes
  and moves each part to Microsoft's newest image without waiting for a SecurityInsight release; a failed try is repeated
  within minutes, never hours later.
- **security: Invardia support access opens only on a request signed by Invardia** for your ticket, and each request works once.
- **security: Invardia support is never a database administrator outside a support session you consented to.** The Invardia
  Support app never runs the installation; a person with the rights at your company runs it.
- **security: a waiting update starts again.** At some installations an update that waited for a running job did not start.

## Security update 2026-12-17 — Microsoft .NET SDK 10.0.405 image for every installation

### Security
- **Every installation moves to Microsoft's .NET SDK 10.0.405 image (Ubuntu 24.04) of 17 December 2026, on the code version
  it runs.** Microsoft published security fixes for this image; nothing for you to do.

## v3.1.98 — Options chosen when starting a job from the web app are used again

### Fixes
- **The options you choose when you start a job from the web app are used again.** At some installations
  a job started that way since 3.1.96 ran with its normal settings instead.
- **Verify on the ServiceNow connector page works again.** The check starts, runs as a check only, and shows its result.
- **A job that cannot read the options you chose stops and says so.** Nothing is run or sent in its place; start it again.
  Scheduled runs are not affected.

## v3.1.97 — Invardia support can add a person; the data sync of a large installation completes again

### New
- **Invardia support can add a person to SecurityInsight at your request.** Where your support level allows changes and a
  support session with your ticket is open, Invardia support can give an existing account or security group of your own
  tenant a role (Reader, Admin or SuperAdmin), or raise its role. It never removes anyone, never lowers a role and never adds
  a guest from another tenant. Each change is signed by Invardia and checked by your installation before it is made, written
  the same way as a change on the Access page, shown there with the ticket and the reason, and mailed to your SuperAdmins.

### Changes
- **The SQL admin group gets its standard name back: grp-si-sql-admins.** Where an earlier update renamed it to
  'SecurityInsight SQL admins', this update renames it back if it may change the group. Usually it may not: the update then
  says so in one line, the group keeps the earlier name for now, and Invardia support gives it the standard name. The group,
  its members and its rights stay the same. A name you chose yourself is left as it is. The same holds for a Community
  installation's own group: 'SecurityInsight Community SQL admins' and its standard name grp-si-community-sql-admins.
- **The health report to Invardia support carries the installation's resource group, how long a normal run takes and what
  the pipeline is doing now.**
- **The texts about signed requests name the menu as it is: Operations > Guards (safety checks).**

### Fixes
- **The data sync of a large installation completes again.** It reads its asset tables in parts when one answer of Log
  Analytics cannot carry them, and an answer refused for its size is no longer asked for again without change.
- **A pipeline step that Azure stopped while it ran is started again once**, where that is safe, and is reported as an
  Azure interruption instead of an unknown failure.
- **The updater's wake-up job is created again.** An installation with one container registry could not create it.
- **A retired setting left on the updater job is no longer reported as a change.**
- **Verify on the ServiceNow connector page starts its check again.**

## v3.1.96 — Safety checks warn earlier and no longer lower your limits

### New
- **Safety checks warn earlier after an update.** For 24 hours after an update that changed engine code, the safety checks warn
  when a run reaches half of a limit. Your limits stay as you set them, and nothing is held because of the warning.
- **Microsoft's security images between updates.** SecurityInsight can now take Microsoft's newest security images by itself,
  without waiting for a new version. Invardia support switches this on for each installation in the time after this update. Until
  then, security images come with the SecurityInsight updates, as before.

### Changes
- **SecurityInsight starts five of its own jobs through a queue.** Invardia support switches this on for each installation; nothing
  changes for you.
- **Schedule changes for five jobs are applied by the updater:** the updater, the image check, the index build, the database setup
  and asset tagging. A change you make under Operations > Jobs is usually applied within a few minutes. While a pipeline run is
  going, it is applied with the next daily update run.
- **An update can wait for an image update that is already running**, for up to an hour. Nothing is stopped.
- **The setting "Forced updates only when named" is retired:** a value you set for it is ignored. Your switch to turn updates off
  still applies.

### Fixes
- **A start that did not happen is said.** When you press Run now and the job does not start, the Jobs page tells you so.
- **A failed update is reported in full to Invardia support:** every job that failed is named with its reason, as in the update log.
- **An update Invardia support starts at once now reaches your installation**, also while a run is going, unless you have turned
  updates off: the run is stopped, the update installed, and the run started again.
- **False positives on one server are saved.** Marking a software detection as a false positive on one server, and undoing it, is now
  saved.
- **Data health counts deactivated Entra apps correctly.** The daily data health check counts an Entra app that its publisher or
  Microsoft deactivated as disabled, the same way the collection stores it.

### Security
- **SecurityInsight's engine works with fewer rights than before.**

## v3.1.95 — Security update: Microsoft's ASP.NET Core image of 15 December 2026

### Security
- **The web app and the MCP server run on Microsoft's newest ASP.NET Core image.** It is from 15 December 2026.

## v3.1.94 — Security update: rebuilt with Microsoft's .NET 10.0.405 SDK image (15 December 2026)

### Security
- **SecurityInsight's containers are rebuilt with Microsoft's .NET 10.0.405 SDK image of 15 December 2026.** The web app and
  MCP server run on Microsoft's newest ASP.NET Core image, which is from 8 December.

## v3.1.93 — The web app starts on demand and stops when nobody uses it

### New
- **The web app starts on demand.** The management web app now stops when nobody uses it and starts again on the first visit, which lowers your Azure cost. The first page after a quiet time can take some seconds while it starts.
- **On demand or around the clock: your choice.** The setting *Web app runs around the clock* keeps the web app running all the time. An installation that chose around the clock keeps it.

### Fixes
- **Report and reminder mails are still sent while the web app is stopped.** The web app is started when a management report or a get-started reminder is due, so the mail goes out within about 15 minutes of its time.
- **Checks wait for the web app to start.** Install, update and health checks give the web app up to 90 seconds to start, and try once more, before they report a problem.
## v3.1.92 — Security update: tighter access checks, and the MCP server works for Pro again

### New
- **Security image release overview.** A new page under Operations shows each security image update: when it was found, when work started, when each ring got it and how long each step took.
- **Protection switches on by itself.** Signed-change protection now switches on by itself after 14 days in which nothing would have been refused. A SuperAdmin can switch it back with a reason. Operations > Guards shows its state in one line.
- **Hosts to exempt from TLS inspection.** A private installation lists the hosts that must not be inspected, before anything is created, and its network check names any host your firewall inspects or blocks.

### Fixes
- **The MCP server works for Pro again.** Pro installations' MCP server answered as if no Pro licence were installed.
- **Smaller fixes to data reads.**
- **Security image updates are named by Microsoft's image** in task texts and What's new.

### Security
- **The MCP server accepts requests only for its own address**, and records each tool call with the caller.
- **Rights are checked on every update** against the approved list; extra rights are reported, never removed silently.
- **System Documentation shows only SecurityInsight's own identities.**
- **Support can be granted rights on the installation's subscription just in time**, removed when the install ends.
- **Release checks run every conformance check** before a release.
- **Database setup now runs again from the new version's code at the end of every update**; if it cannot run then, the updater keeps trying until it has, and the status report shows it until then.

## v3.1.91 — Sign in once when installing, and tighter control of who starts SecurityInsight's jobs

### New
- **Sign in once when installing.** When you install from the installation page, the sign-in you made there is used for the whole install. SecurityInsight keeps it only in memory and removes it when the installer ends.
- **Your company's CA certificate on private installations.** A private installation whose network inspects encrypted traffic can trust your company's own CA certificate, set up with one command and removed the same way.
- **Security review pack in the web app.** Help, Licence and Get Started link the security review pack, so your security team can review SecurityInsight before you install it.
- **Documentation for every script you run.** Seventeen more scripts you run at an installation have their own documentation page, a preview mode (-WhatIf) and a transcript.

### Fixes
- **Support access changes only when the portal says so:** an answer without an access level keeps the level you have.
- **Support sessions are matched to the session you approved** in the Invardia portal.
- **Fewer status messages to Invardia:** at most one extra status message every 15 minutes, and the end of a run is never lost.

### Security
- **SecurityInsight's own processing gets the right to start each of its own jobs, one job at a time**, and any change made to the update job outside SecurityInsight is reported.
- **Changes to Azure Container Apps use a current API version** only.

## v3.1.90 — Pick people by name everywhere, and steadier runs on the largest installations

### New
- **Pick people by name everywhere.** Every field that takes a person or a mail address lets admins search for the person by name and pick them from a list, in Settings, Get Started and the admin pages. You can still type an address yourself.
- **Sign-in names on the access page.** Admin > Access shows each person's sign-in name, and the Changed column shows when a change was made.

### Fixes
- **The CMDB step no longer runs out of memory** on the largest installations: it reads only the data it needs, in parts.
- **Large Risk Analysis reports split themselves** instead of running out of memory when a lookup is too large for one request.
- **Old collections are removed faster** while runs follow each other, giving way to the data sync, so the database keeps its free space.
- **Long steps say they are still running**, so a long database step is never mistaken for a stopped run.
- **Clearer cause on incomplete runs:** the message starts with the code of the first cause.
- **Security image updates are named by Microsoft's image**, .NET version and date.
- **Owner tag on the resource group** is filled in on existing installations; a tag you set is never changed.
- **Wider mail field** on Admin > Access.

### Security
- **Stored sign-in evidence holds no reusable token:** the record of who made a change keeps only what identifies the caller.

## v3.1.89 — Stricter sign-in checks

### Security
- **Stricter sign-in checks.** The web app and the MCP server accept a program's call only with an access token issued for them. Signing in with your browser and connecting your MCP client work as before.

## v3.1.88 — New data is shown sooner, and settings are picked from a searchable list

### New
- **New data is shown sooner.** On the largest installations the newest data is shown as soon as it is collected. The daily mail and the checks then start a little later, because the new data is shown first.
- **Settings are picked from a searchable list.** Time zone, region, update ring, sign-in method and the other settings with a known set of values are now a list you can search, in Settings and in Get Started. A value you set before is kept.
- **The status report says more.** The status report to Invardia now says how far a running step has come, how many records each data source and report delivered, and when a run stopped because it ran out of memory. Community installations send none of it.

### Fixes
- **Pages stay fast on large installations.** The database statistics are kept fresh during long runs, not only when a run ends, so the pages stay fast while new data arrives.
- **Only finished collections are shown.** On installations that run their jobs on their own schedules, a collection is shown only once its data sync has finished, never while it is still being written.
- **Clearer status at the top of the pages.** The line at the top of the pages says when the data shown comes from a run that is still finishing its last steps, or whose last steps did not complete.
- **Licence checks are quieter.** A licence Invardia confirms as current is kept without an error and is not asked for again on every update; a licence that is no longer valid is checked at once.

## v3.1.87 — Built on Microsoft .NET 10.0.16, and the status report says more

### Security
- **Built on Microsoft .NET 10.0.16 and SDK 10.0.405 (released 2026-12-08).** Every SecurityInsight container in this release runs on Microsoft's newest base images: the .NET 10 SDK image (Ubuntu 24.04) and the ASP.NET Core 10 chiseled runtime image.
- **The update check names the code version the installation runs.** This prepares base image updates for installations that run an older code version; those updates come in a later version.

### New
- **A more complete status report.** The status report to Invardia now gives the reason when a setup check cannot tell its state, and carries the Get Started steps. Community installations send none of it.

## Security update 2026-12-08 — Microsoft .NET 10.0.16 for every installation

### Security
- **Every installation moved to Microsoft .NET 10.0.16 and SDK 10.0.405 (released 2026-12-08), on the code version it
  runs.** Microsoft published security fixes for the .NET and Ubuntu base images SecurityInsight builds on: the .NET 10
  SDK image (Ubuntu 24.04) and the ASP.NET Core 10 chiseled runtime image. Each installation's containers were rebuilt
  on them without a code change, whichever SecurityInsight version it runs (3.1.83 to 3.1.86); nothing for you to do.

## v3.1.86 — Security updates of the base images for every code version, a retired asset's tasks close, and task lists open on the open tasks

### Security
- **A security update of the base images for every code version the update rings run.** When the update rings run different SecurityInsight versions, each version gets its own image-only update with the new base images, proven first on the first ring and watched on its own rings. An update ring never receives newer code through a security update.
- **A release is built only on Microsoft's newest base images.** A code release to the first update rings stops when a newer base image is out, so no release ships on an older base image.

### New
- **A complete status report.** Once a day the installation tells Invardia the state of every setup check and the permissions the installation is missing; with every status report it also says the licence it holds and how its web app is doing (restarts in the last hour and day, and failed health checks in the last hour). Community installations send none of it.

### Fixes
- **Long jobs get the full run time.** The updater, the database set-up, the index build and the support database job may run for up to seven days, as the collection jobs do; the short timed jobs keep their own limit and report a stopped run.
- **A retired asset's tasks close.** Findings of a retired asset that still arrive under its asset key now close as asset retired, and no new task opens for them. The first data sync after the update builds every asset's tasks once in full, so it takes longer.
- **Tasks per asset opens on the open tasks.** Remediations > Tasks per asset now shows only open tasks at first, like the other task lists, so a closed task is no longer taken for an open one.
- **Database statistics stay fresh.** The statistics refresh runs whenever one is owed, also after a cancelled run or an update, and goes on where it stopped.
- **Strict guard mode shows its end time.** The header shows when strict guard mode ends, in your local time and number format, on a second line.

## v3.1.85 — Defender for Cloud optional per subscription, a new column no longer holds back data, paused index builds finish first, identity move skips broad Graph rights

### Fixes
- **Defender for Cloud is optional per subscription.** A subscription that does not use Defender for Cloud now gives a complete answer with no findings, counted in one line of the run log, instead of a failed read. The daily data check treats it the same way: it never raises an alarm for it. When Defender for Cloud is later no longer allowed or registered on a subscription, the data check still raises no alarm, and the findings it reported there are held as not known, not checked since its last answer, and are never closed or mailed as fixed: they close only when the asset is retired or excluded, and carry on when Defender for Cloud answers again. When a source's newest complete collection is much older than its newest data, the data check says the source was not checked, instead of comparing today's count with that old collection.
- **A release that adds a column no longer holds back data.** After a release that adds a column, a run first sends one row at a time and waits, for up to ten minutes, until Azure stores every column, then sends the rest; no row is sent twice. A value Azure did not store yet is named in the run log and is not known for that run, never read as removed. A column that Azure starts storing late no longer holds back the whole collection: Risk Analysis keeps what the reports that read it found and closes nothing of them, and the collection stays trusted. Only a column that links or tracks an asset still holds the collection back, as before.
- **A paused index build is finished first.** A database index build that was paused is finished before a new one starts, a paused build of an index SecurityInsight does not ship is stopped with one warning line, and a build that fails logs the database's own error message in full.
- **The identity move leaves broad Graph rights out.** Moving a role to its standard identity never copies the three broad Microsoft Graph rights that are only granted just in time for support; each right left out is named once. Nothing that is in place is removed.
- **Invardia sees paused builds and failed statistics refreshes.** The installation's status report to Invardia now names a paused index build and a failed statistics refresh, and one more report is sent right after Risk Analysis has stored its findings.

## v3.1.84 — Only provably inactive accounts are listed, a deleted asset is retired at once, and the daily data check reads Defender for Cloud correctly

### Fixes
- **Inactive accounts: only provably inactive accounts are listed.** A sign-in that any connected source has seen proves an account active: Entra ID, or Defender for Identity's on-premises logons of the last 30 days -- also for accounts that exist only in on-premises Active Directory, while the setting that leaves those accounts out is off (the default). An account whose last sign-in no source can decide is not listed as inactive; the run log counts those accounts in one line. The same holds for the 90-day guest report. The break-glass report also counts a recent on-premises logon as a sign-in. Findings these reports no longer list close once as "report changed"; there is nothing to do.
- **A deleted asset is retired at once.** When Azure proves a resource deleted, Defender for Cloud still listing it no longer keeps it active. When Azure, Entra ID or Intune proves an asset deleted, a device sighting from before the deletion no longer keeps it active.
- **Data health and Defender for Cloud.** The daily data check reads Defender for Cloud the way the collection does, so it no longer reports the source empty when one of Microsoft's read paths returns nothing.

## v3.1.83 — Mail that is not set up never stops the reports, a short read of devices is never taken as devices removed, and an installation keeps its update ring

### New
- **Mail that is not set up never stops the reports.** When the installation's mail is not set up, is incomplete, or has no one to send to, the Risk Analysis reports are built and stored as usual and only the mail is skipped, with a warning that names what is missing. Before, a missing mail setup could fail the whole run.
- **A report whose data source your tenant does not have is not a failed report.** When Microsoft answers that a data source is not provisioned in your tenant (for example advanced hunting without Microsoft Defender XDR), a report that has never had findings is marked not applicable instead of incomplete, and the mail names the source in one line. A report that had findings before stays not complete and keeps those findings open: a missing source is never taken as everything fixed.
- **A failed step names its own error.** When a step of the daily run fails, the run records the step's own error code and its cause, so the run report names what went wrong instead of a general failure.
- **The mail setup asks Exchange only for what it needs.** `Set-SIMail.ps1` uses the rights the signed-in account already holds. When a right is missing it stops at once and names it, and it waits for Exchange only when it has just activated a role itself. For an app sign-in it changes nothing but a time-limited role activation that ends by itself. When the tenant has no other mailbox to test the restriction against, it says so instead of reporting a failure.
- **Pro: the header shows the environment's name from Invardia.** When Invardia has a name for this environment, the web app's header shows it; it is renamed in the Invardia customer portal. The name on the Settings page is used only while Invardia has none.

### Fixes
- **A short read of devices is never taken as devices removed.** Where the source gives its own count (Entra ID devices and the Exposure Management device readers), the reader compares what it read with that count. A read that stops early is held, the devices it missed keep their last known data, and the run says so. This holds whatever your setting for a sudden drop in devices says, also Accept. Readers without a count are judged as before.
- **An installation keeps its update ring.** Running the install again keeps the ring on record instead of a default. A Pro install without `-UpdateRing` takes the ring Invardia has on record for it, and stops if Invardia names none. Pro: the updater now pulls for the ring Invardia has on record; the Update ring setting on the Settings page is used only when Invardia cannot be reached or has no ring on record. When Invardia is busy, there is no update that run and the next scheduled check asks again.
- **The data sync no longer stops beside a paused index build.** A delete that meets a paused index build waits within a time limit instead of failing the data sync. A build left paused with nothing to resume it is stopped (on the audit trail) and built again at a later quiet time, and a build that stays paused past 28 days is stopped as well.
- **A cancelled run reports its end.** A run that is cancelled now sends its run-end report, so Invardia no longer shows it as running.
- **Smaller fixes.**
  - Some steps that were loaded in a particular way could not find their own helper functions; they now always find them.
  - The message shown when a person may not start or change a job now says plainly which right is missing.
  - The update and the data sync use current Azure API versions for jobs and container apps.
  - A long value in the installation's stored state is kept in full instead of being cut off.
  - A comment in the two Defender for Cloud recommendation reports is corrected; the reports and their findings are unchanged.

### Known limitations
- **A short read that stays below your drop setting is shown only in the run log** for now, not on a page.

## v3.1.82 — Microsoft's sign-in on every installation, SQL auditing of who made what change and Risk Analysis reports that no longer split without end

### New
- **Microsoft's sign-in in front of every web app.** Microsoft's built-in sign-in for the web app is now on for every new installation (the guided install turns it on) and is turned on at every update, with no switch to keep it off. Installations that had turned Microsoft's sign-in off will now see Microsoft's sign-in page. When the install cannot turn it on itself, it says so and the next update turns it on.
- **SQL auditing records who made what change.** Every update now makes sure SQL auditing is on for the installation's own database server (when it is in the installation's resource group), with 90 days of retention, recording every sign-in and change by people and other identities, including changes to the audit itself. SecurityInsight's own routine service traffic is left out where each part has its own identity; its changes to rights and database objects are still recorded. An audit filter you set on SecurityInsight's own workspace is replaced by SecurityInsight's. When an update cannot read the installation's identities it changes nothing that time, says so, and the next update tries again. When the server already sends its audit somewhere else (your own workspace, a storage account or an event hub), SecurityInsight leaves it as it is and says so.
- **People in many groups get their group's role without a directory lookup by the web app.** When a person's sign-in lists too many groups to carry them all, SecurityInsight's engine now reads the members of only the groups named on the Access page (and the groups holding a role on the web app's sign-in application), so those people get the group's role. A group added on Access is read at the engine's next directory read, usually within about 15 minutes; the Access page says so. A read older than two hours is not used, so nobody gets a role from stale data.
  - New installations no longer give the web app any Microsoft Graph permission. Installations whose web app has the Graph lookup on today keep it, and it answers exactly as in 3.1.81.
  - Without the Graph lookup, people search on Access and on a department finds a name anywhere in it, and says "directory unavailable" when the names cannot be read, instead of "nobody found".
- **Pro: no tenant writes after a v2.2 import until an admin confirms.** When the Pro settings imported from v2.2 carry asset tagging or a ServiceNow close-loop connector, the tagging write switches are imported off and the ServiceNow connector is imported in what-if mode. Turning them on asks an admin to confirm the open differences with v2.2, by name, on the Settings and connector pages. A fresh installation's import is unchanged.

### Fixes
- **Risk Analysis reports no longer split without end.** A query slice that was refused as too large, and whose lookups did not get smaller when it was split, could split again and again until the worker ran out of memory, and the run never ended. Such a slice is now stopped and named after two splits in a row that did not make its lookups smaller: its findings are unknown for that run (never "resolved"), the report says NOT COMPLETE, and the report's other slices keep their rows. The local grouping of very many slices also uses far less memory, and a worker that ran out of memory no longer leaves the report's progress count stuck short of its total.
- **The column-fill check at the end of a large report shows its progress.** The check now writes a progress line every few minutes ("stored rows counted N of M") and records its progress, so a long check is no longer silent.
- **A faster data sync, the same rows.** Two slow statements of the data sync are fixed: the copy of carried evidence reads nothing when no report was carried, and much less when one was; the issue rows keep the fast plan. The issue rows' first attempt is now limited by the time this installation took for it in its recent runs; when the limit is reached, one warning says so, nothing is kept from the attempt and the rows are built again. The rows are the same.
- **The connector change log keeps its 90 days without falling behind.** Old change log rows are removed in small, measured batches that do not hold up a connector writing at the same time; what a connector run does not remove is removed in the data sync's idle time. A failure is now reported as a warning instead of being ignored. The retention stays 90 days.
- **The update can stop a hung step again.** When the update stops a job execution that hangs, the stop request is now accepted and takes effect.
- **A device read from Entra ID that stops early never becomes the new normal device count.** Such a read is no longer counted as complete, so its devices are never shown as gone and its count never becomes the level that a sudden drop in devices is measured against. When clearly fewer devices are read than Entra ID or Exposure Management reports, the run log says so with both numbers.
- **Service principals are read again in long identity collections.** The pace at which SecurityInsight sends its grouped requests to Microsoft Graph could grow past the largest whole number it can hold during one collection, and that stopped the whole service-principal read. The pace now grows only when it is used and stays within that limit.
- **Smaller fixes.**
  - The Settings page answers a save with the value as it is stored, and never reports a save as done when nothing was stored.
  - A new installation's guided install stops with the error when it cannot read the existing resources, instead of treating the read as "a new installation" and choosing new names.
  - When Invardia answers that it is busy and says when to ask again as a date, SecurityInsight waits until then (at most two minutes); an answer it cannot read is not retried with a guessed wait.
  - The standing-access checks of the Support app now also read its ownership and its Privileged Identity Management assignments on the SQL admin group, and remove standing ones where the Support app's rights allow; what cannot be read is reported as not known, never as clean.
  - At the support level Read only, the installation reports its support access as read, not None.

### Known limitations
- **The support fixes need Invardia's re-sign at each installation.** The Read only status above, and the fix that keeps opening a support session and removing support consent from crossing, take effect at an installation only after Invardia re-signs its support procedures (with no support session open). Until then the 3.1.81 procedures stay signed and keep working, and every update names the re-sign as a step for Invardia.
- **The v2.2 comparison is not automatic yet.** Until it is, every v2.2 import stays "not checked yet", so the tagging and ServiceNow writes need an admin's confirmation to go on.
- **The column-fill check still reads every stored row of a report;** only its progress is shown.

## v3.1.81 — Get Started leads the menu, a Read only support level and a faster data sync

### New
- **Get Started is the first menu entry.** For admins, Get Started now comes before Home in the menu and shows the number of required setup steps still open (read out as, for example, "3 required setup steps open"). The entry stays in the menu when every step is done; only the number goes.
- **The support level Read only.** Read only opens no support session and gives no admin rights in the database. It takes full effect at the first nightly update after 3.1.81 is installed; until then, a support session still open is closed at the next half-hourly report.
- **Support sessions closed at once when support goes down.** When the support level drops to Read only or None, or support is closed, a support session still open is closed at the next half-hourly report through the same signed close as an explicit close, and recorded. The installation also reports the support levels it knows and the sessions it opened itself (at most 20).
- **Known limitation:** at Read only the support access the installation reports is None until 3.1.82.
- **A failed update step says who acts.** When an installation or update step fails, Invardia is told whether it is the customer's configuration (a missing right, setting or consent, an Azure policy, lock or quota) or a product defect.
- **The size report.** Every registered installation now reports the size of its parts to Invardia with every half-hourly report, including how its web app is set to run (read live), so it can be sized right. The report sent by 3.1.80 was not accepted by Invardia; this one is. Installations keep their web app running 24 x 7 in 3.1.81; running on demand follows in a later version.

### Fixes
- **A faster data sync, the same rows.** The data sync pauses between batches mainly while people may be using the web app (seen or not known); it repeats less work on the findings, builds the summary groups in full, stops the database's automatic statistics updates on three wide text columns, and cleans up working data it no longer needs in idle time. The rows are the same.
  - The first data sync after the update prepares the findings of every kept collection once more (a one-time cost, the same rows). When only the newest collection is built in the run, the older ones are prepared in idle time, and until then the on-demand check still lists them as not prepared.
  - The remediation tasks now work out every finding again each run instead of reusing a stored fingerprint of it; tasks of CIs whose findings did not change are still carried (no extra time seen at a small size; not yet measured at a large installation).
  - When nobody is using the web app, a slow batch no longer makes the data sync pause; throttling or a timeout still does.
- **Asset counts and most queued items stay correct after a dropped database connection.** When Azure SQL drops and recovers a connection just after a step finished, the asset counts are no longer counted twice, most queued mails and Invardia records are queued only once, and no false failure is reported for them. The statements that may run again were reviewed; the remaining ones are tracked for a later version.
- **Vulnerability records held by an older duplicate.** Vulnerability records already held on the target by an older duplicate are now reported per record instead of counted as opened; such runs show as partial with a clear reason.
- **Longer unique names for new installations.** A new installation's globally unique names (SQL server, Key Vault, storage, container registry) carry a 12-character hex part. Existing installations keep their names; when two candidate names cannot be told apart, setup stops and says which to remove instead of making a new one.
- **The licence's product is read from its signed part only.** A licence for another product is not valid for SecurityInsight Pro; a licence issued before the product was part of it is still accepted.
- **Licence requests wait when Invardia is busy.** The licence request, its pickup and the installation key claim wait and ask again when Invardia answers that it is busy, as the update check does.

## v3.1.80 — a brief database connection drop no longer fails the daily run

### Fixes
- **A dropped connection no longer fails the run.** When Azure SQL briefly dropped and recovered a connection while assets were being correlated or their CIs built, the step could fail and the rest of the run was skipped. Those steps now give the same result when they run again.
- **Faster pages and reads.** Closed vulnerabilities, CI names and lifecycle views read through new indexes. The same rows are shown, sooner.
- **Updates wait when the update service is busy.** When the update service answers that it is busy and says when to ask again, the update check now waits up to two minutes and asks again, at most twice, instead of failing that check.
- **Product documentation.** The documentation pages are refreshed, including new pages on the protection score and on AI.

## v3.1.79 — tasks and links for assets that are not a CI get a stable correlation id

### Fixes
- **Tasks for assets that are not a CI.** Before you update, check your transforms: tasks coalesce on u_si_task_id, links on u_si_task_id and u_vulnerability, never u_si_correlation_id. That column now holds the asset's key for such rows, so rows already sent go once more.
- **Before you update: check your transform keys.** In ServiceNow, the staging transforms for the two remediation tables must coalesce tasks on `u_si_task_id` and links on `u_si_task_id` + `u_vulnerability` -- never on `u_si_correlation_id`. Rows already sent for assets that are not a CI go once more with their new id; with these keys they update the records you already have, with the correlation id as key they would create a second record.
- **A truer check after each send.** After sending, SecurityInsight now checks a row it sent by its own id. A blank row of ours no longer stops a send as a ServiceNow column problem, and a row that cannot be found alerts too.

## v3.1.78 — a ServiceNow send that stops part-way now sends an alert mail too

### Fixes
- **Alert when a send stops part-way.** When ServiceNow starts storing rows empty during a send, SecurityInsight stops it and now sends the alert mail, naming the table and the ServiceNow setting to fix. The rest goes on the next run.

## v3.1.77 — a held ServiceNow send now sends an alert mail at once

### Fixes
- **Alert when ServiceNow is held.** When ServiceNow cannot take the send (a table, a column or the connection), an alert mail says why and what was not sent. A new setting adds people who get only this alert.
- **Daily mail says held.** The daily mail now says held when the last ServiceNow send was held, even if a later check only warned.

## v3.1.76 — remediation tasks reach ServiceNow again when the task tables lack a new column

### Fixes
- **ServiceNow remediation tasks.** A remediation task table in ServiceNow that lacks a new column no longer holds the whole push. The missing column is left out with a warning, and the tasks and their links are sent, including those held since November.

## v3.1.75 — one more length in the risk analysis is guarded

### Fixes
- **A guarded length.** One more text length in the risk analysis's column count is guarded against short values.
  Your results do not change.

## v3.1.74 — the update notice says whether a security or a feature update installs

### Fixes
- **The update notice says which update installs.** While an update installs, the web app's notice now says whether it
  is a security update of the base images or a feature update, in the app's own style.

## v3.1.73 — the Community edition carries only its own parts, and keeps every mail it sends

### Fixes
- **The Community edition carries only its own parts.** The Community edition no longer carries parts that belong only to
  the Pro edition; every mail it sends today (sign-in, test and safety-check mails) is still sent.

## v3.1.72 — the 'What changed' comparison finishes quickly on very large installs

### Fixes
- **'What changed' finishes in minutes on very large installs.** On very large installs the 'What changed' comparison with
  the previous collection could run for hours and hold back the remaining summaries of a data sync. It now reads each
  collection directly and finishes in minutes. Same results.

## v3.1.71 — the newest security updates of the base images are part of every release

### Fixes
- **Your containers run on Microsoft's newest base images again.** Version 3.1.70 was built on the base images from before
  the latest security update, so installations that took it went back to the older images. This release is built on the
  newest base images, with their security updates.
- **A release can no longer bring older base images.** Before a release goes out, its base images are compared with the
  ones every installation already runs. A release that would bring older ones is stopped before it reaches anyone.

## v3.1.70 — a waiting run always starts before background clean-up

### Fixes
- **A run you asked for starts first.** When a run waited in the queue, the pipeline could start the background work on
  earlier collections at every check instead, and the run kept waiting. Now no background work starts while a run waits:
  the run starts at the next check, and the pipeline's log says why the background work waited.
- **Background work makes room for a run.** Background work that is already going stops at the end of its current piece
  as soon as any run waits, and the waiting run starts at the next check. The run request is kept until its run starts.
- **The once-a-day rule is unchanged.** When runs go back to back and no quiet time came in 24 hours, a short, bounded
  piece of background work may still go before the scheduled run, at most once a day.

## v3.1.69 — the data sync no longer keeps a second copy of the findings

### Fixes
- **No second copy of the findings.** The data sync kept every collection twice: once as the stored findings that every
  page reads, and once more as a finding history beside them. Nothing a page shows needs that second copy, and keeping it
  cost several minutes of every data sync, even at a small installation. It is now off by default, so the data sync
  finishes sooner.
- **Every page reads the stored findings of the collections you keep.** Pages, trends, data out and tickets show what they showed before.
- **The copy left by earlier releases is removed between runs:** at once in the nightly maintenance window where it runs, otherwise in small steps between runs, never while a run is active.
- Support can still switch the history on for a diagnosis (setting "Keep the finding history").

## v3.1.68 — the finding history no longer holds the data sync

### Fixes
- **The data sync works on the newest data only.** It writes and builds the newest collection and reads the one before
  it to show what changed. In 3.1.67 a check of all stored finding history ran in every run and could use up the
  history step's time; that check no longer runs during the data sync.
- **Clean-up of older data runs between runs.** Removing data past its retention, removing old tasks and old asset
  details, and filling in values on older rows now happen when no run is active, in small steps that stop as soon as a
  run starts. Vulnerabilities over time is now updated from the days with new events instead of being rebuilt every run.
- The newest collection's results are the same as before, and older collections keep what is already stored. Pages,
  trends, data out and tickets were never affected.

## v3.1.67 — the finding history works on the newest collection only

### Fixes
- **A run now writes only the newest collection's finding history** and reads only the one before it. Older collections
  are no longer checked again row by row in every run.
- **The finding history keeps the newest collection and the two before it.** Older collections, and collections whose
  history was never completely written, are removed in idle time, in small paced steps that give way as soon as a run
  starts. They are never written again. The update itself removes nothing.
- The finding history always follows the kept collections; the setting SI_Data_HistoryDays no longer applies.
- **The data check reads its sample in a few requests instead of one per record**, so the check step is back to its
  earlier time. Its Defender for Cloud sample is now read correctly: in 3.1.66 that one source was judged on a wrong
  row, so its result can change, toward the correct one.
- Every stored finding is the same as before.

## v3.1.66 — the data sync finishes reliably and in about half the time

### Fixes
- **The data sync spent most of its time checking itself, and could hang there for hours.** It checked its finding
  history against the stored rows row for row, rebuilt its remediation tasks a second time to compare them, and ran
  several other self-checks in every run. These checks no longer run inside the data sync. One quick check remains:
  the counts and checksums of the finding history must match the stored rows; when they do not, the stored rows are
  shown and sent, as always, and the run says so plainly.
- On installations where the history is completed in idle time, writing it stops early when its measured pace cannot
  finish within this run, and goes on in idle time.
- Every stored row is the same as before; only the time changed.

### Checks moved out of the run
- A run no longer checks its own results again in full. These checks are gone from the run: the finding history compared
  with the stored rows, the duplicate checks, the comparisons of a quick build with a full one, the weekly full rebuilds, the
  risk analysis bucket proof and the comparison of the Defender recommendation hand-off, and the data health check's full
  read of every source.
- The data health check now compares a count per source and reads a sample of records; it still holds data out when the
  data does not add up.
- These checks now run in SecurityInsight's tests before every release, and stay available on demand.
- Their run messages are gone, and so are the settings SI_RA_BucketProof, SI_RA_BucketProofMaxRows and
  SI_RA_DefenderFilterCompare; a value still set for them has no effect. Error codes are unchanged.

3.1.65 was not released; its change (the history writing that stops early, above) ships in this release.

This release also contains everything in 3.1.64.

## v3.1.64 — the data sync looks rows up directly in more places

### Fixes
- **Parts of the data sync searched a whole working table for every row.** The finding history, the linked findings,
  the remediation tasks, the duplicate check, the CI identifiers and the correlation suspects now
  look rows up directly. Every stored row is the same as before; only the time changed.
- The first data sync after this update builds the remediation tasks in full once, because how they are built
  changed; the tasks are the same, and the next runs build only what changed again.

This release also contains everything in 3.1.63.

## v3.1.63 — a slow check of the finding history no longer holds up the data sync

### Fixes
- **The data sync could run for many hours on a small database.** Every run checks the finding history row for row
  against the stored rows. On a small database that check could take hours, and the data sync waited for it. The check
  now gets as long as the rest of the data sync has taken (at least 10 minutes), then goes on from where it stopped in
  idle time or on the next run. The stored rows are shown and sent in the meantime, as always; nothing that is not yet
  checked is ever shown.
- If the history stays more than one run behind, the run now says so as a warning. An installation that is still
  bringing its older history up to date may see this warning on several runs until it has caught up.

This release also contains everything in 3.1.62.

## v3.1.62 — a large installation's data sync no longer stalls on the issue rows

### Fixes
- **The data sync could run for hours on a large installation.** Updating the issue rows compared every stored row
  with every new row of the collection. It now looks each row up directly. Every stored row is the same as before;
  only the time changed.

This release also contains everything in 3.1.61.

## v3.1.61 — the data sync no longer repeats work, and shows its progress

### Fixes
- **The data sync took about twice as long as before.** Several parts of it repeated work or waited on small batches:
  - the newest collection was prepared twice in one run; it is now prepared once;
  - carrying a risk report's results from an earlier run looked for duplicates the slow way and in very small batches;
    it now uses the table's index and batches sized by how fast each one goes;
  - the remediation tasks read the same evidence again for every finding of a key, and their clean-up searched
    the whole table on every batch; they now read each key once and clean up by key;
  - the history of older collections was brought up to date during the nightly run; it now happens while the
    installation is idle, and the nightly results are complete without it.
  Every stored row and every report result is the same as before; only the time changed.
- **A long data sync looked stuck.** It now writes a progress line every few minutes while it loads a collection,
  carries report results, builds the remediation tasks and writes the finding history.

This release also contains everything in 3.1.60.
## v3.1.60 — an urgent update reaches every installation, and SecurityInsight sizes itself to what it uses

### New
- **An urgent update is applied at once.** When an update is marked urgent for your installation, the 15-minute check
  cancels the run that is going, installs the update, reads the new version back and starts a full run. New runs wait
  while this happens, never for more than six hours. An installation whose updates are switched off is not updated and
  says so. If it cancelled a run and the update cannot be installed, a full run starts on the version you have, so the
  cancelled run is replaced. If the update stops part way, the next check ends the wait and starts that run.
- **One sizing rule for the jobs, the web app and the databases.** Jobs are sized to your tenant and grow one step by
  themselves after a run that ran out of memory or came close to its limit; they shrink one step only after seven quiet
  runs. The short 5- and 15-minute jobs run at 0.5 CPU / 1 GiB, the web app at 1 CPU / 2 GiB, and the AI assistant's
  app runs only while AI is switched on. At a small installation, a database that stayed quiet for a full measured week
  is lowered one tier, and the identity database runs at S0 at every size; a large installation's main database is never
  changed. A size you set yourself always stays.
- **Excluding an asset is easier.** An entry on the Exclusions page now also matches the asset's display name, an
  application's id and the asset's id at each source, and an entry ending in `*` matches every name that starts with it.

### Fixes
- **A run that was started in another way showed as idle.** Your installation now reports a pipeline run as running
  however it was started, and a run started without the installation's own settings stops at once and says why,
  instead of running where the web app cannot see it.
- **A first create could fail in a subscription where an Azure resource provider was not registered yet.**
  SecurityInsight now registers the provider, waits until it is ready and tries once more; the update checks the
  providers before it creates anything.
- **Changing the web app's sign-in settings while a new version of the web app was still starting could leave the web
  app unavailable.** The change now waits until the web app is fully ready, and restarts it once if a container cannot
  start. The check after an update also gives a web app that is just waking up more time to answer.
- **The support access and job request jobs started without a waiting request.** They now start only when a request
  is waiting.
- **The "New" badge on Help and What's new is blue,** like every other information badge. Red and amber stay for
  things that need your action.
- **A few database statements could fail on a value without the separator they look for.** They now handle it.
## v3.1.59 — the data sync and the Detailed risk reports complete while an index is being built

### Fixes
- **The data sync could stop at an installation where an index of the finding table was being built in the background.**
  An update pauses that build until the installation is idle again; while it was paused, the data sync's first check of
  the table's columns was refused and the data sync stopped. That check now leaves
  the table alone while the build is paused, and the data sync carries on. The last complete results stayed published meanwhile: no finding was shown as resolved, and nothing was removed.
- **At one installation every Detailed risk report ended incomplete because the run could not collect them from the
  workers that had built them.** The step that combines the workers' results now handles every result the same way.

## v3.1.58 — the Detailed risk reports and the data sync complete again

### Fixes
- **The Detailed risk reports were not written on 3.1.57, and the data sync after them stopped with an error.** A change
  in 3.1.57 asked the database for a locking mode that its finding table does not allow, so every Detailed report ended
  incomplete; the step that keeps a report's last complete result then met a second fault and stopped the data sync.
  Both are fixed. While a report was incomplete, its last complete result stayed published: no finding was shown as
  resolved, and nothing was removed. The first run on 3.1.58 writes every report again.
## v3.1.57 — updates are checked twice a day, and the data sync of large installations is faster

### Fixes
- **A check that counts duplicate remediation tasks could run for more than a day at very large installations and hold up
  the data refresh; it now finishes in minutes and can never hold up the refresh.** The check gives the same counts and
  examples as before. It also has a time limit of 15 minutes: if it ever needs longer, it stops, the run says so in one
  warning, no duplicate counts are recorded for that run, and the data refresh carries on.
- **An enterprise application that Entra shows as Deactivated is now handled like a disabled account.** An application
  can be deactivated by its publisher, or disabled by Microsoft, while its "Enabled for users to sign-in?" setting is
  still Yes. SecurityInsight read only that setting, so such an application still counted as an active, vulnerable asset
  and could top the Risk Analysis. Now it is left out of Risk Analysis, finding actions and connectors exactly like a
  disabled user, by the same disabled-accounts settings; its open findings are kept as they are, not closed, and if the
  application is activated again it is included again and the same findings carry on. Nothing changes for applications
  that are active. Deactivated service principals now show AccountEnabled / IsEnabledActive = false in the identity
  profile, Log Analytics and the workbook, and leave the risk reports like a disabled user.
- **A duplicate asset merged into an older collection no longer rebuilds that collection's change lists, top tier-0
  assets, grouped summaries and remediations in full.** Only the rows the two assets touch are rebuilt; the rest stays as
  the collection was prepared, with the merge applied. When that can't be shown, the collection is rebuilt in full as
  before.
- **A duplicate asset that keeps coming back is resolved while the data is loaded.** Once SecurityInsight has merged a
  duplicate asset into the asset it belongs to, it remembers that and puts the duplicate's findings on the right asset
  in every later load, instead of merging it again after each load. The stored findings are the same as before.
- **SecurityInsight checks for its update twice a day**, at 18:30 and at 08:30 local time of the installation's Azure
  region, so an update released in the evening is installed the next morning instead of the next evening. A running
  pipeline run is never stopped: the update then waits until the run has ended. A timer you set yourself is kept. The
  08:30 check can install a release during working hours; the web app then restarts and is briefly unavailable while it
  does.
- **An update no longer stops at once when Azure reports the database setup step as stopped while the step is still
  finishing**: it waits a few minutes for the step's own result, as it already did for a step reported as failed. When
  the update is held, its message says whether the last result it found is from an earlier run or from a run started
  beside the update.
- **The Summary groupings of the largest installations are worked out in about half the time** -- each finding is read
  once for both the full and the counted figures. The groups and every count are the same as before.
- **A report that could not run because a list it needs could not be read now says so with its own error code.** Before,
  it was reported to support as a failure of unknown cause.
- **SecurityInsight Community is published from one place**: the release tools no longer create release tags themselves.
- **The finding history's row-for-row check takes time in step with the number of findings**, and the job page shows how
  far the finding history is: which collection, writing or comparing, and how many findings are done.
- **The finding history no longer stalls on very large collections:** a slow part is split and tried again, and a step
  that hangs is closed and reported.
- **An update that waits for a running pipeline run is shown as waiting, never as failed.** While a run is going, the
  update now decides first that it waits, before it downloads anything, and it installs between that run and the next.
- **A short outage at Invardia no longer shows the update as failed.** When Invardia's update service does not answer for a
  moment, nothing is changed at the installation and the next update asks again; the update's result says so only when
  something at the installation itself failed.
- **No pipeline run can start while an update is being installed.** During the database setup step of an update, the
  update now keeps its hold on the installation, also when that step takes longer than 15 minutes.
- **An install reports a scheduled start that has not begun as the time it was due**, so a missed start stays visible.
- **A collection whose run was cancelled, stopped or failed before it finished is never built, shown or sent**, also when
  the run was stopped after Risk Analysis had ended; it is removed by the retention, and the data sync names it in one
  line. A run that a re-run continues is not affected, and the collection views never show a collection the data sync does
  not build.
- **The views' prepared context is filled report by report also where reports' rows lie side by side**, and when a report
  is not filled that way, the log says why in one line.
- **A report carried over from an earlier collection keeps its linked findings.** When a run does not complete a report and
  the report's last complete result is carried into the new collection, the findings that were linked into another finding
  of the same asset come with it. Before, they were left out of that collection. Every collection is now checked against the
  linking rules once, also one that an earlier data sync passed over. When a collection was not, the run log says so and
  the installation's status at Invardia shows it, so support is told.
- **The mapping page's preview works on large installations.** It could run the database out of memory when it read
  findings kept in the finding history; it now reads each finding's source record once and shows the same counts.
- **The Department choices and counts of a collection's views show the findings' departments.** A newly prepared
  collection listed every finding under "(none)" there, so the Department dropdown and its counts offered no department
  until the collection happened to be prepared again. They now follow the departments the findings are assigned to, and
  collections prepared earlier are brought up to date once: on a large installation over a few data syncs, each going on
  where the last one stopped. A collection whose findings are no longer stored keeps its counts as they are.

- **Large risk-analysis results no longer run the worker out of memory.** The rows of a large query part are processed
  a part at a time and written once, in the same order and with the same values as before; a part too large for the
  worker's memory is staged in the installation's storage and removed as soon as it is written.
- **Risk Analysis workers running in parallel no longer deadlock on the same collection.**
- **Rows with equal scores are now always listed in the same order.**
- **The rows of a report written to the JSON file and to Log Analytics list their columns in the report's own order.**
- **The Risk Analysis workbook's Details sheet carries every report column again.** Since 3.1.30 it could hold only the
  four trace columns (collection time, solution version, trace name and trace id), and a run whose result came in one
  part wrote no workbook.
- **The patch cycle and the Top 50 findings count the findings of a report that spells a column in other letter case.** A
  report naming its CVE column "CVE" instead of "Cve" could have its findings left out of the patch cycle's catch-up
  fixes and the Top 50 findings.

### Faster
- **The key figures of the largest installations are worked out about one and a half times as fast**, and a patch or
  component name with mixed spellings (upper and lower case) now always shows one spelling. Every other figure is the
  same as before.
- **An update no longer makes the next nightly data sync rebuild everything.** The data sync now rebuilds in full only the
  parts and the reports an update really changes: a release that changes one report's definition rebuilds that report's
  findings, and one that changes nothing they use rebuilds nothing beyond the usual checks. Every run still checks a
  rotating seventh of all CIs and a sample in full, so every CI is checked within 7 runs, and the pages and everything sent
  stay exactly the same. A new setting, **One data model** (on by default), keeps the previous way of choosing what is rebuilt as a backup for support; switching it off never forces a full rebuild.
- **The data sync replaces the findings per CI faster at the largest installations:** a finding that is seen again has
  its record compared once instead of twice. The three longest steps of a run -- this replace, the Top 50 lists and key
  figures of a detailed run, and both passes of the vulnerability close-loop -- now record where their time goes, part
  by part, in the run's step timings.
- **Preparing the views' list of vulnerabilities and recommendations no longer takes minutes when the database picks a
  slow plan.** The same rows are stored as before, byte for byte.
- **The attack-path report from vulnerable devices to Azure is built much faster at large installations.** The lists of
  each path (how the device is entered, the credentials found, the identities reached) are now built in the database, and
  the rest of each row by a compiled helper -- many times faster at large installations. The report holds exactly the same rows as before, now always in the same order (by device, then by target).
- **The finding history reads far fewer database pages.** Each stored finding version now keeps its full source record
  on its own pages, the way the findings and the CIs already do. Pages and the history steps that do not show the record
  no longer read it. Every value shown or sent stays the same, and nothing is rewritten during the update.
- **The finding history's list of findings per run takes about a quarter of the space.** It is rebuilt onto compressed
  pages while nothing else runs, a little at a time; no row changes, and later runs are stored compressed from the start.
- **The remediation tasks are built from what changed.** Only the software evidence that changed is written again. Each
  run carries the tasks of every asset whose findings, lifecycle, asset values and software evidence did not change, and
  builds the rest in full. The tasks are the same as a full build: a share of the assets is built in full every run and
  compared, and any difference means the whole run is built in full before it is shown or sent. One build after an update
  records what the next can carry; steady runs build remediation tasks about a quarter faster. Switching the **One data model**
  setting off goes back to the full build.
- **The One data model setting is on by default, and switching it off needs no rebuild.** This release keeps the stored
  findings of the kept collections exactly as before, whichever way the setting is set, so switching back to the previous
  way works at the next run. The storage savings of the one data model come in a later release. If the pages, exports or
  mails cannot read which way the setting is set, they read the stored findings (the same data, only slower) and say so once
  (si-set-0401); they never show fewer findings.
- **An older collection kept only in its finding history is read from that history, never shown empty.** While its history is
  not ready to be read -- right after this update its new page columns are filled and the history's indexes built, which can
  take days at the largest installs -- or while the One data model setting is off, opening such a collection stops with a
  clear message (si-set-0401) instead of showing no findings, and the collection lists mark it "kept in history". A CI's
  history list says how many such collections it does not show, and why.
- **Checking the finding history now takes a fraction of the time:** each run checks a rotating part plus a random
  sample, and any difference is put right at once with a warning.
- **When a newly found duplicate asset is merged, the older collections that were already prepared only have the moved
  findings worked out again.** The findings' values, the facet and day counts, the departments, the services and the
  counts without exempted findings are brought up to date for what moved, instead of preparing those whole collections
  again. After a merge, an older collection's key figures and lifecycle groups show today's CI values, as a full
  preparation does, while every other page stays as the collection was prepared, with the merge applied.

### Diagnostics
- **Every long part of a run now records its time and the database's peak load.** The CI build records each of its
  phases, including the end-of-build marking, and the clean-up after a run records the refresh of each copy the pages show
  and the statistics refresh. For every phase of the CI build, the data sync and the close-out, the highest data read and
  log write of the database while that phase ran are recorded too, so support can tell a database tier that is too small
  from a slow step. Measurement only: no data changes.
- **The data sync records how long each part of preparing the views takes, per collection.** This is measurement only:
  the stored data stays exactly as before. It shows where the time goes at large installations, so that part can be made
  faster next.
### Operations
- **One-time work in the first data sync after this update:** it checks every kept collection against the linking rules
  once. A collection that was linked before is not changed and nothing in it is built again; measured at about 12 seconds
  for a collection of 150,000 findings, and about 1 to 2 minutes for a collection of about 1 million findings, so the sync
  takes that much longer per kept collection, once. A collection that carried a report over from an earlier one gets that
  report's linked findings back; when one of them becomes a finding of its own again, that collection is built again once
  in that same run.
- **After this update, the finding history's new page columns are filled in place** (about 16 seconds per 300,000
  findings) instead of every kept collection being written again; the collections are read from the history again after
  the next check of what their pages return on a rotating seventh of the assets and a 10 % sample, in the same data sync;
  on a very large installation the filling is spread over a few runs, and a collection waiting for it is read from its stored
  rows until then.

### The finding history (one data model)
- **Every page, export, output and mail reads the findings from the finding history**, the findings list included: the
  rows shown and sent are the same as before, and a collection whose history is not ready yet is read from its own rows.
  The **One data model** setting (on by default) turns this off again; off reads the findings exactly as before.
- **The newest and the published collection are read from their own rows**, so their pages are exactly as fast as before.
  **Older collections' findings lists read from the finding history**, up to about a third more database pages for the
  full list and up to about a sixth more for one CI's list; every other page of an older collection reads about the same
  as before.
- **The finding history gets four more small indexes**, built by the index-build job one at a time, in one go and only
  when it fits the window; **the history step writes about a fifth longer**. Until they are built, the pages read the
  findings as before.
- **A one-time rewrite of the finding history**: the history's member rows carry more of the findings page's columns, so
  each kept collection's history is written again once after the update.

## v3.1.56.2 — security update of the base images

### Fixes
- **Security: base image updated.** Image only, no product change.

## v3.1.56.1 — security update of the base images

### Fixes
- **Security: base image updated.** Image only, no product change.

## v3.1.56 — the Community installer ships with every release, and the status at Invardia says more

### Fixes
- **The Community installer is part of every release download** and always carries the version it installs, also when a
  security patch of the release's images is published.
- **The installation's status at Invardia shows which version each run used**, a run that was stopped is shown as ended,
  and the update's result is reported right after the update.
- **The setup no longer gives the Invardia Support app any of the engine's own roles.** Roles given before stay as they
  are until Invardia changes them.
- **Community installations that update keep old-named copies of three sample files beside the new ones.** Nothing reads
  the old copies, and they can be deleted.

## v3.1.55 — the Azure recommendation reports complete again

### Fixes
- **Two Azure recommendation reports complete again.** Since 3.1.53 the detailed Azure recommendations report and the
  detailed Defender for Cloud recommendations report ended not complete at every run, because the check of whether the newest
  recommendations were read in full could not run. Their findings were kept, and none were closed.
- **With AI switched on, AI requests have been refused since 3.1.42 because the daily AI limit could not be read; they
  run again now, within the daily limit.** The saved AI answers are read and kept again too.
- **The same fix in a few other places that read data the same way**: the quick notice to Invardia when support access
  is opened or closed, the update progress reported to Invardia, and the setup check of the Azure OpenAI sign-in.

## v3.1.54 — large installations show their newest data again

### Fixes
- **Large installations: the software update tasks step no longer takes hours.** It now works each finding out once
  instead of comparing every task with every finding, so the data sync finishes and the newest data is shown again. The
  tasks are the same as before.
- **Invardia Support can read the query plan of a slow database step, never the data.**
- **The database's built-in guest account holds no role and cannot connect**: the database setup step takes it out of
  every database role where it is in one, and checks the result.
- **The views' context of large installations is built faster**, and the same spellings are kept every run.
- **Large installations: the data sync's repair of report names and the task reports no longer slow down faster than the
  data grows.** Each finding is now read once instead of once per batch, and the number of vulnerabilities per remediation
  task is counted before the summary is built. The results are the same as before.
- **The finding history of large installations is checked about twice as fast.**

## v3.1.53 — no more false "not refreshed" warning, consistent exports, and updates started by hand go through

### Fixes
- **The run report no longer says Defender for Cloud recommendations were not refreshed when they were.** Every Azure
  run collected in parts warned "recommendations not refreshed this run" although the recommendations were published.
- **A Defender for Cloud result that was not read in full: the reports that use it say it is not complete**, and nothing
  is closed because of it. An installation with no open recommendations now shows them as
  read, not as missing.
- **Exports read one consistent picture while data changes**: SI's database reads each export as of one moment,
  and an export whose rows changed while it ran is refused, never handed out mixed.
- **An update started by hand is no longer mistaken for the scheduled one** and ended early when it starts close to a
  scheduled update time.
- **The identity-names report is no longer cut short** at installations with long identity names; it is stored whole.
- **Support sees more of an installation's health**: the last pipeline run with each step's time and result, and the
  result of the image clean-up after an update.
- **Smaller fixes**: exports with more rows than one sheet holds continue on a second sheet ("Full details 2").

## v3.1.52 — large installations finish their runs, a warning when data is old, and the 3.1.51 data corrections

### New
- **A warning appears when an installation's newest data is older than 36 hours** (setting), on every page for Admins
  and on Home and the wall board for readers, with the last run's result.

### Fixes
- **Large installations: the Detailed CVE report no longer runs out of memory at its final check** (it reads the stored
  rows in pages), and a failed report's stored rows are reported removed only after a check finds none left.
- **The statistics refresh is no longer re-created on every update** (each update took a short schema lock on it).
- **Asset profiling streams its rows instead of holding them all in memory**, so large installations no longer run out
  of memory while profiling. One correction comes with it: a yes/no property stored as the text "False" was read as yes
  in 3.1.51 and is now read as no, so some identity properties change once after the update.
- **Software update tasks are brought up to date once after the update**: each task's full product list is read again,
  so some tasks show as changed one time. No task is lost.
- **An update busy in a long database step is no longer stopped as having no sign of life**: it keeps reporting while it
  works, and an update that is still working is not stopped (up to the 6-hour limit).
- **Defender recommendations are read in pieces instead of all at once**, so large installations no longer run out of
  memory while reading them, and a recommendations refresh that fails is now reported as failed instead of passing
  silently.
- **Azure resources moved between resource groups are no longer retired as deleted**; resources wrongly retired this way
  by 3.1.51 come back by themselves.
- **The update now removes references to deleted managed identities from jobs and apps**, so new jobs can be created again
  at installations that carried them.
- **After every update only the current web app version answers**: older versions of the web app are switched off, so
  nobody reaches an older version.
- **Exports include every row, with no 50,000-row limit**: they stream from the database instead of being held in memory.
  An export whose data changed or was republished while it ran is refused, never downloaded short.
- **The privileged-identity tier read no longer reports "complete" when Log Analytics could not be read.**
- Repeated column titles in exports carry their field name, e.g. "More details (MoreDetails)".
- **Scope rules on the affected product now also match products in long product lists** (over 4,000 characters), so
  some rules match more findings once after the update.
- **Software update tasks are held open when the source listed more affected software than SI keeps**; ServiceNow
  remediation tasks carry a new optional field u_si_software_lists_complete (yes/no); u_si_cleared also names that field
  when it is empty, so tasks are sent once after the update.

## v3.1.51 — job buttons work again, deleted assets retire at once, exploited findings due in 14 days, clearer tiles and columns

### New
- **Deleted assets retire at once.** An asset deleted in Entra ID, Azure or Intune retires at once (proof of deletion
  only) and its findings close as 'asset deleted in <source>', never as fixed; a deletion that is undone reopens it.
  On by default; switches on Settings > Assets no longer seen. For Intune this needs one new read-only Microsoft Graph
  permission on SecurityInsight's engine identity, DeviceManagementApps.Read.All; Invardia grants it at each
  installation — until then Intune-deleted devices wait the usual grace period.
- **Pages always load their newest scripts after an update**; if a page can't load (e.g. sign-in expired) it shows
  'This page needs a reload' with a Reload link.
- **Actively exploited findings are due within 14 days**, whatever their severity: a finding whose exploit is
  verified, or that is in an exploit kit.

### Changes
- **The executive tiles say what they count**, with the formula line and an (i) on each tile. 'Fixed
  vulnerabilities, last 7 days' now counts real fixes only (retired devices no longer count as fixed). A score change
  against a run from before 3.1.46 shows 'not comparable'.
- **Column titles in words everywhere, exports included.** No column is titled with its raw name, in the pages and
  in the CSV and Excel exports. Scripts that read exports by the old header names need updating.
- **Days to fix:** the default for a medium finding is now 60 days (was 90) and for a low finding 90 days (was 180),
  so some findings may show as overdue sooner. Your own values are kept. A due date set in Defender for Cloud
  governance is kept. The top severity is labelled Very High.
- **Operations > Commits shows who in words** (SecurityInsight update, engine, web app, Invardia Support app …); a
  template install is now one commit.
- **Connector status: 'Held' is now 'Not proven fixed'.**

### Fixes
- **Buttons that run a job work again** (one step, Refresh, Run now, Update now, Apply settings, Test mail, Send now, template release) — their requests were refused since the job-request queue arrived.
- **Cancelling a run no longer reports its last finished step as failed.**
- **The Resend page's 'send again' and 'undo' work again.**
- **One task per product and version.** A vulnerability naming several products (e.g. nodejs and .net) now gives one
  task per product and version, each with its own paths; the old combined task closes once as 'task changed'.
  Software found only in the registry shows its registry key as path. The ServiceNow grouping field is a sorted,
  stable list.
- **Defender for Cloud update recommendations are typed by their action.** About 180 'Update <package>' tasks become
  software-upgrade once; their configuration tasks close once as 'task changed'.
- **Sign-in methods per user (passwordless, MFA strength) fill in again at every install** — they were unknown since
  the cache broke; identity collection reads groups and app permissions in batches (much faster); a role on a deleted
  group no longer marks the admin read incomplete.
- **Finding-history pages get their 10 page indexes** (built online in the idle window after the update).
- **Faster collection:** asset profiling builds its rows 5–7 times faster with the same result, so runs are shorter
  at large installations.
- **Compact views.** The view header is compact, columns get sensible widths, long values wrap on two lines and the
  full text is kept — extra columns are sent whole, never cut; you can resize every column, and a 'Full text' button
  per column shows every line; your choice is saved with your layout.
- **Report parts are sized from what the last run returned**, so a small report no longer keeps many parts.
- **Properties SecurityInsight writes itself never show as new context**, and Schema overlays is no longer a menu item.
- **The Invardia Support app gets a just-in-time database grant**: it is given for a support session and removed at
  the end of an installation.
- **The Departments page no longer fails to load** when an asset has no lifecycle value.
- **System Documentation** is named the same everywhere.

## v3.1.50 — the job buttons through a queue, faster Remediations pages, and profiling rules grouped by kind

### New
- **Profiling rules grouped by kind.** Configuration > Profiling rules lists the rules in collapsible groups, one per
  kind of condition.
- **A Defender recommendation's task follows Defender's own remediation type**, so each task says the kind of work it
  needs.

### Fixes
- **The job buttons go through the queue.** Run now, Stop, schedule changes, template release and mail send-now go to
  the installation through a queue, so the web app itself holds no right to start jobs. The update now makes the job
  that takes the requests, with only the settings that job needs. Invardia gives the web app this one right at each
  installation (send only, on that one queue); until it has it, the buttons work as before.
- **Faster Remediations pages.** The task reports' values are kept ready, and the database's statistics are refreshed
  at the end of each data sync, so the first click on a Remediations page answers quickly.
- **One finding when Defender for Cloud and the Exposure Graph report the same recommendation** on the same CI.
- **Security domain and category owners named by e-mail address are recognised at sign-in**: SecurityInsight looks up
  their account once and stores it, so they can decide their requests.

## v3.1.49 — duplicate recommendations merged, the full task context to ServiceNow, and jobs started through a queue

### New
- **Every remediation task sent to ServiceNow or the SQL hand-off now carries its full context:** what to do first (for
  a bundled library: the application to update, its version and where it's installed, with the library and its CVEs as
  the reason), detected paths, recommended update, remediation, CVE ids, risk, exploit, end of support, due date,
  lifecycle, the asset, 'also reported by', and a More info link to the task's page in SecurityInsight. ServiceNow: add
  the new columns from the table definition on the connector page; until then they are skipped with one warning.
- **Duplicates not merged are shown.** Operations > Data quality shows duplicates not merged ('Duplicates not merged');
  the run log warns with examples.

### Fixes
- **Duplicate recommendations from several providers are merged.** When Defender for Cloud reports 'Update <software>'
  for software whose CVEs are already on the same asset, it becomes evidence on those CVE findings ('Also reported by')
  instead of a finding and task of its own; its old task closes once as 'task changed'.
- **A merged recommendation is closed as 'Linked'.** A recommendation merged into a CVE finding is sent to ServiceNow
  and the SQL hand-off as closed 'Linked' to that CVE finding, never as fixed and never dropped.
- **The job buttons work again.** Run now, Stop, schedule changes, template release and mail send-now work again from
  the web app. They now go to the installation through a queue, so the web app itself holds no right to start jobs. At
  installations where this needs one more right, the page says so: ask your admin to re-run the Invardia Support app
  setup script (Setup level); until then the buttons work as before.
- **Support access:** a support session's close no longer cancels another session's waiting request; each request is
  answered in turn.
- **Guests are recognised again at sign-in.** Guests kept on a department or as advisor by e-mail address are
  recognised again at sign-in: SecurityInsight looks up their account once and stores it, with no object id to enter
  by hand.

## v3.1.47 — a page for every remediation task

### New
- **A page for every remediation task.** Each remediation task has its own page: what to do, the application, its
  version and every path, the asset, the dates, and every finding behind the task (with export).

### Fixes
- **Signed requests show local times.** The signed requests page now shows its times like every other page.

## v3.1.46 — the protection score gives credit for every fix

### New
- **The protection score gives credit for every fix.** Each asset now has a health from 0 to 100. Every open fix lowers
  it: Very High -25, High -10, and Medium and Low together at most -20. The average health of each tier counts with a
  fixed share of the score: Tier 0 40 %, Tier 1 30 %, Tier 2 20 % and Tier 3 10 %. Earlier runs keep the score they had.
- **The formula next to every protection score.** The formula, with your own settings, is shown next to every
  protection score: on the Executive overview, in the Executive report and on the wall board.

### Fixes
- **Support access closes when it should.** When several support requests waited at the same time, a request to close
  support access could fail, and the access then stayed open until it expired. Every request is now answered on its
  own, and a close always goes through.
- **The update reports its progress while it refreshes the pages' data.** On a large installation the update's
  refresh of the CI and asset pages can take a long time. It now says when it starts and how far it has come, and a
  finished update is no longer reported as stopped.
- **Remediation tasks: the application columns sit right after the task.** Application, Application version, Paths and
  Detected paths now sit right after the task, also in layouts you saved; the asset's own columns follow the task's columns.
- **Summary groups keep one spelling of a value** (for example User and user), so the run's history check no longer
  reports false differences. The first data sync after the update writes the grouped Summary rows once more.
- **The finding history's checks no longer time out during an update**; they run in the next data sync.

## v3.1.45 — Actual Risks or Within Accepted Lifecycle on Security recommendations

### New
- **Actual Risks or Within Accepted Lifecycle.** Security recommendations Summary and Detailed have a choice above the
  table. **Actual Risks** is the default and shows every open finding as before. **Within Accepted Lifecycle** shows
  only the findings past their accepted time to fix, with the line "An open finding counts as a risk only after its
  accepted time to fix" under the choice. The wall board's table offers the same choice, and the Protection Score
  tile keeps its sentence. The choice follows into the Summary drill-down and the exports. A run that finished before
  this version shows no choice until the next run.

## v3.1.44.2 — the finding history writes only what changed

### Fixes
- **The finding history writes only what changed.** A finding that did not change between two runs keeps its state, so
  each run records only the new, changed and closed findings instead of writing every finding again. The data sync's
  history step is short again on every installation.
- **Bundled libraries: one task per application.** A library that comes bundled with several applications (for example
  one library in five install folders) is now one remediation task per application, named after the folder it is
  installed in, with every path shown in full and the application's version in its own column.
- **A disabled service principal is handled like a disabled user.** It no longer counts as a vulnerable asset, even when it
  holds high privileges.
- **"CI key" on the remediation task list.** The task list's column for the asset's own reference is now headed
  "CI key", so it no longer shares the heading "CI id" with the CI id column.
## v3.1.44.1 — the vulnerability close-loop step runs again

### Fixes
- **The vulnerability close-loop step runs again.** In 3.1.44 the close-loop step stopped at its start; it now reaches
  its database again, and a check makes sure every step's script can load what it needs before a release.
- **Security image updates within 15 minutes.** Every installation checks every 15 minutes for a newer security update
  of its images and applies it at once, without stopping a run that is going.
- **Release checks run first.** The quick release checks and the ring check now run before the tests, so a problem is
  found in seconds instead of after the tests.
## v3.1.44 — large installations finish their runs much sooner

### New
- **Results prepared as they arrive.** Risk Analysis stores each finding ready to show, so the nightly data sync no
  longer reads every finding again to prepare the views.
- **Only what changed is worked out again.** The data sync and the vulnerability connector work on the findings that
  changed since the last published run. Every run also builds a rotating seventh of the assets and a random sample in
  full and compares them, so every asset is checked in full at least once in seven runs; any difference and that run is
  built in full. An update builds in full only when it changes what the build produces.
- **Finding history.** Each run is kept as finding states instead of a full copy, and every run compares it with the
  stored rows. Pages, connectors and the vulnerability connector read the history only when that run was verified;
  otherwise they read the stored rows as before. The history is kept for 30 days.
- **Totals worked out from what changed.** Key figures, summary groups and "what changed" are worked out from the
  findings that changed and compared with a full build every run; any difference and the full build is published.
- **The data sync starts per report.** The views' context of each report is prepared as Risk Analysis finishes it.
  Nothing is published before the whole run has ended.
- **Faster vulnerability report.** The vulnerability report asks Defender in parallel within Defender's own limits,
  and each part counts only its own vulnerabilities.
- **Bulk loading, checked per batch.** The largest writes go to the database in batches, each counted and checked
  before it is kept.
- **Old collections removed in seconds.** On large installations old collections leave the database in one step
  instead of a little at a time. The published run and the collections that are kept are never touched.
- **Faster totals on large installations.** The largest tables get columnstore indexes, built when the installation is
  not busy, so totals and key figures read far less.
- **Less memory for Defender answers.** Risk Analysis reads large Defender answers piece by piece.
- **Mail set up through the update.** Support can switch mail on and set its recipients and sender through the
  installation's own update; every change is recorded in the change log and read back.

### Fixes
- **One unreadable report no longer holds back the run.** When part of a report could not be read because of a passing
  service problem, that report shows its last complete result, marked with its date, and the rest of the run is shown.
  A query problem is still reported as a failure.
- **Parallel loading no longer blocks itself.** Risk Analysis workers that load findings at the same time no longer
  wait on each other.
- **Time limits on Azure reads.** Each Azure read has a time limit, every retry is logged and a progress line appears
  each minute; a read that gives up is marked unknown, never shown as empty.
- **Mail off records nothing as sent.** With mail switched off, no queued mail, monthly report or digest is recorded
  as sent.
- **Database load visible to support.** Your installation reports the size of SecurityInsight's own tables, its
  heaviest queries and a database size recommendation to support, as numbers only. Query text is never sent.

### Good to know
- The first run after this update builds everything once in full, so it takes longer than usual; the runs after it are
  the faster ones.
## v3.1.43.5 — the Azure collection no longer waits silently on Defender for Cloud

### Fixes
- **Each Defender for Cloud read now has a time limit.** On large installations the Azure collection could wait
  an hour or more without a word in the log. Every retry is now logged and a progress line appears at least every
  minute. A read that still gives up is marked as unknown for that subscription, never shown as nothing found.

## v3.1.43.4 — security update of the base images

### Fixes
- **SecurityInsight's containers are rebuilt on Microsoft's newest base images.** Microsoft published security
  fixes for the .NET and Ubuntu base images SecurityInsight builds on; this release moves to them.

## v3.1.43.3 — security update of the base images

### Fixes
- **SecurityInsight's containers are rebuilt on Microsoft's newest base images.** Microsoft published security
  fixes for the .NET and Ubuntu base images SecurityInsight builds on; this release moves to them.

## v3.1.43.2 — security update of the base images

### Fixes
- **SecurityInsight's containers are rebuilt on Microsoft's newest base images.** Microsoft published security
  fixes for the .NET and Ubuntu base images SecurityInsight builds on; this release moves to them.

## v3.1.43.1 — security update of the base images

### Fixes
- **SecurityInsight's containers are rebuilt on Microsoft's newest base images.** Microsoft published security
  fixes for the .NET and Ubuntu base images SecurityInsight builds on; this release moves to them.

## v3.1.43 — AI switched off is off everywhere, and a run never fails because the AI connection is missing

### Fixes
- **AI off wins over every AI switch.** With AI switched off for your installation, no engine, no AI summary and no tier
  catalog build uses AI, whatever their own switches say.
- **No failed run without an AI connection.** When the AI summary is on but the Azure OpenAI connection is not set, the
  run says so once and builds the Top 50 lists without the summary. Before, a complete Risk Analysis run ended failed.
- **Support can switch AI off.** Support can switch the AI summary and each engine's AI switch off for your installation
  through the nightly update, never on.

## v3.1.42 — the attack-path reports to Azure complete at the largest installations

### New
- **Alert at the AI daily limit.** When the AI daily limit is reached, Invardia receives an alert as well as the warning in
  the run log, so support sees it at once.

### Fixes
- **Attack-path reports use the stored graph.** The two reports on devices with high-severity vulnerabilities that allow
  lateral movement to Azure answer every part from the graph SecurityInsight stores once per run, so they complete at the
  largest installations. A part that cannot use the stored graph is said as a warning in the run log.
- With AI switched off, the update leaves the Azure OpenAI roles of the engine and web identities alone and does not
  mention them.

## v3.1.41 — AI is off unless you switch it on, asks only about what changed, and stops at a daily limit

### New
- **AI daily limit.** *Configuration > Settings > AI* has a daily limit in tokens next to the AI switch, with what it
  costs per day. At the limit SecurityInsight sends no more AI requests that day and tells you once.
- **AI asks only about what changed.** With AI switched on, an asset is asked about only when the facts that decide its
  answer changed, 25 assets per request, with only those facts. Raw device data is never sent.
- **AI is off by default.** Every AI feature is off until a person switches it on in Settings, in both editions.
- **A stuck step no longer holds an update.** A pipeline step that has written nothing for far longer than it usually takes
  is stopped and reported, and the update follows when the run has ended. A step that still writes progress is never stopped.

### Fixes
- The update's first step, pointing itself at the new release, works again instead of waiting until the end of the update.
- An AI request is tried at most twice, and a request the service refuses is not sent again.
- Every deck the tools build opens in PowerPoint.
## v3.1.40 — every change is checked against the signed sign-in of the person who made it

### New
- **Signed changes.** The engine checks the signed sign-in of the person behind every web app change before it acts.
  SecurityInsight first only observes; once a SuperAdmin adopts the configuration on *Configuration > Signed requests*,
  an unverified change is held and explained.
- **Access and History in both editions.** *Configuration > Access* and *Configuration > History* are part of the
  Community edition too. Every security control is the same in both editions.
- **Narrower database rights, step by step.** Support can narrow each component's database rights to exactly its job,
  through the nightly update: first a plan that changes nothing, then the change, read back, and a way back.

## v3.1.39 — Defender for Cloud from two sources; long data syncs finish

### New
- **Defender for Cloud read from two sources.** SecurityInsight reads your Defender for Cloud findings both from Azure
  Resource Graph and from Defender for Cloud itself, per subscription, and combines them. Findings that one source stops
  returning are still read from the other.
- **Support can load a licence edition.** Support can request a licence edition for your installation, or switch back to
  the previous licence, through the nightly update. Only a licence signed for your own tenant is ever installed.

### Fixes
- **New vulnerabilities counted correctly in data health.** Data health counts a vulnerability that Defender reports on a
  device after a collection as new, not as missing from SecurityInsight.
- **Long data syncs finish.** A long data sync keeps a valid sign-in to the database for its whole run, and a short service
  fault in Log Analytics is retried instead of ending the step.
- **Every failed run names its cause.** Each failed run reports a stable code that says what happened.
- **Collection picker and Findings page.** The collection picker shows each run's time and rows only; the Findings page
  lists only the runs whose findings are kept.
- **ServiceNow checks of the task tables.** They check the connection, the table and its columns, without a false warning.
## v3.1.38 — support can switch off a report whose data source your licence does not include

### New
- **Reports switched off by support.** When a report's data source is not part of your licence, support can switch that
  report off for you, the same way an Admin does under Reports. The change is in the change log with who asked and why.

## v3.1.37 — the Findings page lists only the runs whose findings are kept

### Fixes
- **Findings lists only kept runs.** The Findings page's collection picker lists only the runs whose findings are kept (the
  newest 3 by default), like every view.

## v3.1.36 — the collection picker no longer says older data

### Fixes
- **Collection picker without older data.** The collection picker shows each run's time and rows only; Run health >
  Reports lists every report of the run.

## v3.1.35 — task views open from every task report; no older-data note on the pages

### Fixes
- **Task views open from the task reports.** Opening Tasks per asset or Task findings from a task report (a product, a
  group, an action) shows the tasks with their detected paths.
- **No older-data note on the pages.** When some reports of a run show older data, the pages no longer show a note
  about it; the collection picker still says "older data", and Run health > Reports lists every report.
## v3.1.34 — task views show where to fix; one filter; Verify on the ServiceNow connector works again

### Fixes
- **Detected paths in the task views.** Tasks per asset and Task findings show where the product was found on the
  asset (the disk paths from Microsoft Defender), so you know where it needs fixing. Every task column is shown by default.
- **One filter on the task views.** Tasks per asset and Task findings filter with the grid's own filter, like every other
  view; the task reports' filter is one compact row. The note about reports with older data is one slim line.
- **Verify on the ServiceNow connector page starts the check again.** SecurityInsight's pipeline job starts it within 5
  minutes and the result shows on the page.
## v3.1.33 — security update of the base images; the earlier sign-in component removed

### Security
- **SecurityInsight's containers are rebuilt on Microsoft's newest base images.** Microsoft published security fixes
  for the .NET base images SecurityInsight builds on; this release moves the engine, the updater, the web app and the
  MCP server to them.
- **The earlier sign-in component is no longer part of the release.** Every installation signs in with Microsoft's
  built-in sign-in; the separate sign-in component that came before it is no longer carried, built or offered.

## v3.1.32 — remediation tasks for IT operations, linked everywhere; complete attack-path reports at large installations

### New

- **Task reports for IT operations** (Remediations > Task reports), each with export and a click-through to the tasks
  behind a row:
  - **Deploy once, fix many**: one row per action across all assets -- the assets it covers (and how many are Tier 0/1),
    its highest severity and risk rating, the CVEs it removes and the tool that fits (patch tool, software deployment,
    policy, Azure, manual). Actions on many assets come first, ranked by the risk they remove.
  - **By product** (and version), **by any dimension** (tool, kind, owner, department, IT service, OS, age and more),
    **actions no mass deployment fits**, and **opened and fixed per week**.
  - Every report, Tasks per asset and Task findings filter by IT service (from the CMDB link), OS and OS version, device
    type, subscription, resource group, location, tool, kind, tier, owner, department, age, and by the findings' severity,
    risk rating, security domain, category and subcategory. A task matches when one of its findings matches, and it is
    then counted over those findings.
  - Tasks now show their highest risk rating next to their highest severity.
- **Management report, chapter 6 "Remediation"**: open tasks and the assets they cover, opened and closed as fixed since the
  last report, the oldest open task, open work per tool, and the **Top 50 actions** -- in full on the page, in the PDF and in
  the mail, and on five slides in the presentation pack.
- **Tasks linked everywhere**: the asset page and the CI page show the asset's remediation tasks (open first, every task
  reachable); a finding's page lists the task it belongs to; an asset name on the task pages, the findings list and a
  finding's page opens the asset page with its linked objects.

### Fixed

- **The CI page lists every finding.** Its two findings lists stopped at 500 without saying so; they now page through all
  findings, and the headings give the true totals (open and overdue counted over every finding).
- **Attack-path reports complete at the largest installations.** The two reports on devices with high-severity
  vulnerabilities that allow lateral movement to Azure read Microsoft's attack-path data once per run and work out the
  paths in SecurityInsight's own database, instead of asking for the whole graph again for each part of the report. The rows
  are the same as before; a read that fails keeps the report's last complete result, and nothing of it closes.
- The asset filter on Tasks per asset matches the asset exactly (it also matched assets whose name only started the same).

## v3.1.31 — the task's own columns in the Tasks view

### Changed

- **Remediations > Tasks per asset shows the task's own columns.** Paths, Closed, Reopened, Highest weighted risk and
  Security domain are shown by default, and they stand with the other vulnerability columns: the
  weighted risk next to the risk score, the security domain next to the tier, the paths next to the application, the closed
  date and reopen count with the other dates. A layout you saved yourself stays as you saved it; reset the layout to get the
  new default.

## v3.1.30 — remediation tasks per asset, ready for ServiceNow

### New

- **Remediation tasks, on by default.** SI now groups findings into tasks an admin can act on: one per vulnerability per
  asset (split by software version), one per application for a library bundled inside other programs (all its paths
  listed, in full), and one per configuration setting. Page: Remediations > Tasks per asset (a task's findings open from its row), with export.
  Department owners see the tasks of their own findings.
  - A task closes as "fixed" only when its findings are proven gone; a version change with the finding still there closes
    it as "task changed".
  - Two new ServiceNow outputs (tasks and task findings) are on by default. They send once their Import Set table names
    are entered on the ServiceNow data-out connector page; until then they are "not set up" (no error, nothing sent).
    Installations that already send to ServiceNow get them switched on by the update, read back and recorded in the
    change log; an admin can switch them off.
  - The task build runs per owner range, so its memory and database load stay small at any size (tempdb at 600,000
    findings: 220 MB instead of 4 GB), with exactly the same tasks as before. Values are kept in full: no task name, key,
    application or CVE is cut.
- **ServiceNow connector page.** The two new task tables can be entered next to the vulnerable-item table. "Verify table
  schema" checks all tables: each column present, missing, too short or the wrong type, and which new columns can be
  switched on.
- **ServiceNow grouping fields.** The vulnerable-item output can carry 14 more fields (security domain, category,
  subcategory, report, risk score and rating, tier, fix KB, affected vendor and product, security grouping, exception).
  They ship OFF and are switched on per installation (Connectors > Fields sent, or by support), once ServiceNow has the
  fields. A field ServiceNow lacks is left out with one warning per run; the rest of the row still goes.
- **ServiceNow task outputs consistent with vulnerable items.** Same date format (UTC), the same clear marker (a reopened
  task clears its close date and reason), and the same columns and row fingerprint on the REST push and the SQL hand-off
  views. Long values reach the SQL route whole.
- **Attack-path reports more reliable.** Each slice is sized to half of the query back end's own time limit (Defender,
  Log Analytics and the Sentinel data lake each have their own); a timed-out key query now splits the slice like any other
  timeout; a report is only marked complete when its row count was read after the query. The Top 50 report pass now
  accepts columns written in another case.
- **Where software was found.** Every software finding keeps the full path on every drive and the application it belongs
  to, so a wrong conclusion (for example web-server files in a user folder on a file server) can be seen and corrected.
- **False positive on this server.** An Admin can mark a software detection as a false positive for one server (Assets &
  services > Assets (CIs) > Software detection exceptions), with a reason, audited and reversible.
- **Tenant name search from SI's own data.** People and group pickers search what SI already collected, with no result
  limit; a name not yet collected is looked up by the engine. The pickers no longer read the directory from the web app.
- **Plainer warning mails.** Data-quality notices now say what happened, whether anything was lost, and whether you need to
  do anything.
- **Faster and leaner at large installations.** The vulnerability step and the software-evidence join use a fixed amount of
  memory whatever the size; every record gets the same decision and ServiceNow receives the same as before.

### Known

- The finding key on a task link and the CI lifecycle are stored at up to 256 characters (real finding ids are at most
  100), and a finding's title at up to 1,000; both are to be widened together with the finding lifecycle.
## v3.1.29 — faster nightly runs at large installations

### Performance
- **The data sync reads each finding once.** Its derived passes work from one read of every finding instead of reading the
  stored data again in each pass; the results are identical, column for column.
- **The vulnerability step skips work it never used.** Findings on assets that are frozen, retired or not seen are no
  longer read into its two passes; their records get exactly the same decisions as before.
- **The vulnerability step does its per-finding work compiled.** The same rules decide every value; the bulk work around
  them runs as compiled code.

### Fixes
- **A long attack-path report shows its progress.** While it splits slow requests, the run keeps reporting progress, so it
  is no longer flagged as not moving.

### Security
- **New installations deploy the MCP server closed to the internet.** It answers only inside the installation; running
  the installation again never reopens it.
## v3.1.28 — only the images in use are kept

### Security
- **The image clean-up keeps only what runs.** After an update, the installation's container registry keeps only the
  images its jobs and apps run (and their signatures); earlier images are removed. A rollback is a newer fixed release.
- **Unused SecurityInsight repositories are emptied.** A repository SecurityInsight created that nothing runs from any
  more is emptied; repositories SecurityInsight did not create are never touched. When what runs cannot be read, nothing
  is deleted.

## v3.1.27 — the right rights, set by the update itself

### Security
- **Each SecurityInsight identity holds exactly the rights it needs.** Rights it no longer uses are removed by the update;
  rare, powerful rights are given only on demand by the support partner, never kept; the rights normal operation needs
  are granted at setup and read back.
- **The web app reads no Azure details itself.** The System Documentation's facts are gathered by the update and shown by
  the web app from the database, so the internet-facing web app needs no read right on your resource group.
- **Settings are changed only by the update.** A support partner sets a value on the update job; the update applies it,
  reads it back and records it -- never a direct database change.
## v3.1.26.1 — tighter Key Vault rights for the web app

### Security
- **The web app keeps no earlier Key Vault right.** The update removes the right to write secrets that the web app held
  before it handed secrets to the updater, read back.
## v3.1.26 — AI works with the newest models, and the switch leaves nothing behind

### Fixes
- **AI works with the newest Azure OpenAI models.** SecurityInsight now asks for answers the way current models expect
  (and adjusts once by itself when a model refuses a setting), so the AI summary and the web chat work with the
  newest models too.
- **The earlier sign-in leaves nothing behind.** Once an installation runs Microsoft's sign-in and keeps its sign-in
  keys in its own storage, the update removes the earlier sign-in's images and keys -- each step read back.
- **Scripts are published unsigned, always.** A dormant signing path is removed, and a check keeps it out for good.

### Under the hood
- Every release hands its approved list of rights to the support partner, so its checks always compare against the
  current list.
## v3.1.25 — signed in all day, and updates that finish in one go

### Security
- **Signed in all day without a new sign-in.** The web app now checks that every sign-in token is still valid, and the
  page renews the sign-in by itself before it runs out -- so a working day stays signed in, and an expired token is
  never accepted.
- **The sign-in check proves itself at start.** Each time the web app starts, it runs Microsoft's own token check on
  test tokens (one valid, four invalid). If that check does not hold, the new version is not taken into use.
- **SecurityInsight never gives itself rights on your AI.** A leftover way to grant the web chat its Azure OpenAI role
  is gone; the role is yours (or your support partner's) to give.

### Fixes
- **An update finishes in one go.** Steps that come with a new version (for example the sign-in and AI settings) now
  run in that version during the same update, instead of one scheduled update later.
- **Microsoft's sign-in switch prepares its own storage**, so the one right it needs can be given at the first ask.
- **A short network or "busy" hiccup during an update is reported as such**, not as a failure, when nothing changed
  and SecurityInsight stays healthy on the version before.
- **The unused AI key setting is removed** once AI runs without a key and no key is kept anywhere.
- **The documentation's version is reported**, so a support partner sees when it falls behind.
## v3.1.24.1 — the switch to Microsoft's sign-in finishes on large installations

### Fixes
- **The sign-in keys move off the Key Vault even when the web app is busy.** Right after the switch, the web app can
  still be applying its previous change; the move now waits for it and tries again, instead of leaving the keys in
  the Key Vault until a later update.
- **No wrong advice about the sign-in.** An installation on Microsoft's sign-in is never told to turn it off for the
  earlier sign-in front.
## v3.1.24 — AI without a key

### Security
- **AI works without a key.** With AI turned on and the Azure OpenAI endpoint and deployment set, SecurityInsight signs
  in to your Azure OpenAI resource with its own identities: the engines, the AI summary and the web chat. No key is
  stored or needed. SecurityInsight's identities need the role "Cognitive Services OpenAI User" on that resource; you or
  your support partner give it, and SecurityInsight never gives itself a role. Each update checks the role and says
  plainly what is missing.
- **A key from an older setup is only a fallback.** An installation that still has a key keeps working: the key is used
  only when the sign-in with SecurityInsight's own identity is refused, and the run log says once which way AI signed in.

### Fixes
- **The web chat follows your AI settings.** Each update gives the web chat the endpoint and deployment from your
  settings, and takes them away when AI is turned off. The web app restarts only when a value changed.
- **The engines follow your AI settings.** Each update gives the engines the endpoint and deployment from your settings,
  so a change on the Settings page reaches them without a new install.
- **Get Started no longer asks for a key.** The AI step is done when AI is on and the endpoint and deployment are set.
  The key field stays only for older setups and is marked optional.
- **The Azure OpenAI check script starts after a sign-in.** The downloaded check script no longer stops at once when it
  is run after signing in with an application.

## v3.1.23.1 — new MCP clients find Microsoft's sign-in by themselves

### Security
- **A new MCP client finds Microsoft's sign-in by itself.** The MCP server tells an MCP client where to sign in and what
  to ask for, so a new client connects without extra setup. Besides its health answer, only this sign-in information is
  open, and neither carries any data.
- **The MCP server answers people only.** A person signs in as themselves with the SecurityInsight MCP permission, and
  sees only what their SecurityInsight role allows. An application signed in as itself is no longer answered: a tool
  that used the MCP server that way now signs in as a person.

### Fixes
- **Stop and update never stops a run it could not read.** It stops a run only when it has read that run's record and
  the record names the running run. When the record cannot be read, nothing is stopped and nothing is started, and it
  says how to go on: start the update on its own (it waits for a running run by itself), or try again once the record
  can be read.
## v3.1.23 — every public address behind Microsoft's sign-in

### Security
- **The MCP server is behind Microsoft's sign-in too.** It answers only requests that carry a valid Microsoft sign-in,
  and still checks the token and the person's role itself. Only its health answer is open, and it carries no data.
- **Every public address is checked.** Each update lists every part of the installation that is reachable from the
  internet and reports any that is not behind Microsoft's sign-in.
- **The web app verifies who signed in.** With Microsoft's sign-in, the person comes only from a sign-in token the web
  app verifies itself (signature, tenant, audience and age), never from a header alone.
- **No Key Vault access for the web app.** After the switch, the web app keeps its sign-in keys in its own storage and
  gives up its Key Vault rights, each step read back.
- **The updater only reads group membership.** It no longer holds any right to change group memberships; it checks that
  the database job's membership is in place and, when it is not, names the support step.
- **Leftovers of the earlier sign-in are removed.** After the switch, its settings and its database tables are removed
  and read back; anything else it left is reported.

### Fixes
- **A refused save says who refused it**: SecurityInsight's own message as given, or that the sign-in layer refused it
  and the page should be reloaded.

## v3.1.22 — saving works with Microsoft's sign-in

### Fixes
- **Saving a form works with Microsoft's sign-in.** With Microsoft's built-in sign-in switched on, a form save was
  refused. The web app now lets the browser send its own address to SecurityInsight only (never to another site), which
  Microsoft's protection against forged requests needs, so every save works again.

## v3.1.21 — Microsoft's sign-in switches on reliably

### Fixes
- **Switching on Microsoft's sign-in waits until the web app is ready.** When an update has just rolled out a new web
  app version, the switch now waits for it to finish (and tries again while Azure says another change is in progress)
  instead of stopping. Nothing was left half-done before; the switch simply did not happen.
- **The account picker is always shown**, also when an installation sets its own sign-in parameters.

## v3.1.20 — choose the account at every sign-in

### Security fixes
- **Microsoft's sign-in always asks which account to use.** With Microsoft's built-in sign-in, the account picker is
  always shown, so an admin can sign in with a separate admin account instead of the account the browser is already
  signed in with. The no-access pages offer "Sign in with another account".

## v3.1.19 — Microsoft's built-in sign-in can protect the web app

### Security features
- **Microsoft's own sign-in in front of the web app.** The web app can sit behind the built-in authentication of Azure
  Container Apps: every visitor signs in with Microsoft Entra before reaching SecurityInsight, the organisation's
  Conditional Access applies, and no password or secret is stored -- the web app's managed identity proves itself to
  Entra. Sessions last a fixed eight hours. It is switched on per installation by the support partner; until then the
  current sign-in stays as it is. When it is switched on, every step is read back and anything that does not check out
  is put back as it was.

### Fixes
- **Group access keeps working with the new sign-in.** SecurityInsight reads each person's groups itself, so access
  given to a group works the same with Microsoft's sign-in.

## v3.1.18 — security update: the parts reachable from the internet hold only the rights they need

### Security fixes
- **The web app and the MCP server hold only the rights for their own data.** Their identities keep the rights they use
  for their own work (reading the install's data and jobs, their sign-in keys) and nothing that manages jobs, other
  identities or rights. Every update checks this and removes anything more, read back. The web app setup and the mail
  setup no longer give these identities more.
- **Until the next version**, Run now, stopping a run, schedule changes, template releases and the "send now" of a mail on
  the web pages show a message instead of acting. The scheduled pipeline runs as usual, and queued mails go out with the
  next scheduled mail run. The next version brings these actions back in a way that needs no such rights.

### Fixes
- **A short network fault to the database is tried again.** When the connection to the database fails for a moment while
  it is being set up, SecurityInsight tries again after a short wait instead of stopping the run.

## v3.1.17 — every mail goes once, records never move back, and What's new in the web app

### New features
- **What's new in the web app.** Help > What's new shows what every SecurityInsight version brought, newest first, in
  plain words, with a "New" mark after an update until you open it. The same text is on invardia.com and, for the
  Community edition, in WHATSNEW.md on GitHub.

- **Security updates install within the hour.** When a security update of the images SecurityInsight runs on is released,
  the install takes it within the hour, without waiting for the nightly update: it builds the patched images in its own
  registry and swaps them in, part by part. A running job is never stopped for it: it finishes on its image, the next one
  starts on the new one. The old images are removed once a job has run successfully on the new one, and the install
  reports which images it runs.

### Fixes
- **Data correlation waits while a data table is still taking a new field.** It used to stop the run, and every step
  after it was skipped. It now reads again for a few minutes, and the run goes on as usual.
- **A mail that should go once goes once.** The Risk Analysis mail goes at most once per pipeline run, and the daily
  summary mail at most once a day, also when a step runs a second time. The mail queues (exemptions, reports, sign-in
  and governance mails) are claimed before each send, so two senders never send the same mail. A mail that waits
  because the send right could not be checked keeps its tries, as before.
- **A record's collection time never moves back.** When two collections of the same kind write at once, the device or
  identity record that a newer collection wrote is always the one kept; the log counts the records an older collection
  left alone.
- **A collection's saved verdict on its source data is removed together with the collection**, and the verdicts that
  were left behind by older versions are removed too.

## v3.1.16.1 — security update of the sign-in page

### Fixes
- **The sign-in page in front of the web app is rebuilt on Microsoft's newest security updates.** Microsoft published
  security fixes for the .NET components the sign-in page uses; this release moves to them.

## v3.1.16 — only complete collections are kept, updates stay alive, and a held install is never quiet

### Fixes
- **Only complete collections count toward the collections that are kept.** A collection built on incomplete source
  data never pushes a complete one out of the kept history any more. At most one such collection is kept, the newest,
  for diagnosis; it is never shown or sent. Every other one is removed, and the log names each removed collection and
  why its run was not complete. The published collection is always kept.
- **A held install is never quiet.** When data out is held because the newest collection was built on incomplete source
  data, the status SecurityInsight reports says so on every run and every hour: since when it is held, and which
  complete collection is the newest.
- **An update stays alive during long database work.** A long database statement of an update now reports that the
  update is still working, every 5 minutes, in the log. A working update is no longer stopped as if it had hung. A real
  hang is still stopped.
- **The updater moves itself to the new version right after the engine jobs are healthy**, not at the very end of the
  update. An update that is stopped later no longer leaves the updater on the old version. A move that fails is tried
  again at the end of the update.
- **A step whose container never started is started again; a step that did run is never started twice.** SecurityInsight
  now waits until Azure's own start events have arrived (they can be up to 15 minutes late) before it decides, and a
  step that is still running is followed instead of started a second time.
- **The pipeline status shows a finished run as finished**, also while an update runs right after it.
- **Mail waits when the send right cannot be checked.** When Microsoft does not answer the check of the shared
  mailbox's send right, the mail is held and keeps its tries; the next run checks again.
- **The end of an update's log now arrives**, and the image clean-up's result line shows the count the registry ends at.
- **The identity collection's quick user count works again.** It was refused on every run, so the collection fell back
  to a slower full read.

## v3.1.15 — a collection goes out only when its run finished every step

### Fixes
- **Nothing is sent out from a run in which a collection step failed.** A collection is now trusted only when the run that
  built it finished every step it is built on. Until now a source step that failed in the run — for example a collection
  whose container could not start — still left the previous successful result as the newest one, so the collection
  looked complete. Now such a collection is held: nothing is sent from it to ServiceNow or the workbooks, what they have
  stays, and the next complete run sends what changed. The log names the step that did not finish.
- **A re-run from a later step is judged by the run it continues.** When a run is started again from a later step, each
  step it did not run is judged by how that step ended in the run being continued, so a failure there still holds the
  collection.
- A step that is switched off, or a step running beside Risk Analysis that it does not read, never holds a collection.

## v3.1.14 — data out checks the very collection it sends

### Fixes
- **Data out now checks the collection it actually sends.** Each run records, together with its own collection, whether
  it was built on complete source data, and the data sync checks that record for the collection it is about to send —
  not whatever source run happens to be newest when the sync starts. A collection built on incomplete source data is
  held: nothing is sent from it to ServiceNow or the workbooks, what they have stays, and the next complete run sends
  what changed. When a collection carries no record (a run from an older version), the source runs decide, as before.
- **A held data out is now a warning in the log**, with the collection's time and why it was held, so it is never only
  an information line.

## v3.1.13 — only trusted data goes out, device sign-ins are read on every run, and old images are cleaned up safely

### Fixes
- **The privileged sign-ins of the devices are read on every run.** A device that a Tier 0, 1 or 2 account signs in to
  takes that tier.
- **A problem with one tier source no longer makes the whole run incomplete.** Only that one value is shown as unknown on
  the devices, with a code that says why; everything else of the run is complete and goes on as usual.
- **Nothing is sent out from a collection that was built on incomplete source data** — not to ServiceNow, not to the
  workbooks. What they have stays as it is, and the next complete run sends what changed.
- **The clean-up of old container images stays alive during long work and says what it does as it goes**: it records what
  it keeps before it deletes anything, and writes each repository's plan and result at once.

### Changed
- **Every installation keeps the findings of its newest 3 complete runs** — the newest and the 2 before it — instead of 7.
  Older runs keep their totals for the trends. Each run whose findings are removed is named in the log as it goes.

## v3.1.12 — a week of history, a steadier attack-path analysis and a faster end of Risk Analysis

### What's new
- **Every installation keeps the findings of its newest 7 runs**, so What changed and the history pages go back a week.
  The number is a setting. When the database is 70 % full or more, SecurityInsight keeps one run fewer each time (never
  fewer than 2) and says so, instead of filling the database.

### Fixes
- **A query part that Microsoft's Advanced Hunting keeps timing out on is split into smaller parts** instead of being
  asked again the same way, so a heavy attack-path report completes instead of leaving parts unread.
- **The Summary view is built for every collection the web app shows**, also when one preparation step failed the night
  before; it no longer says "not built yet" for the collection you are looking at.
- **The end of a large Risk Analysis is much faster**: the Top 50 lists and key figures are worked out in the database
  instead of reading every result row one at a time (hours at the largest installations). The results are the same.
## v3.1.11 — old images are cleaned up, the patched .NET packages, and a complete security pack

### What's new
- **The installation's own registry keeps only the current release and the one before.** After an update has been
  checked healthy, the updater deletes the older images from the installation's own registry and says per repository
  what was deleted and what is left. A rollback of one release uses the image that is kept; an older one is rebuilt.
  Nothing is deleted when the update did not end healthy or when the previous release is not known.

### Fixes
- **The web app's .NET packages carry Microsoft's November security update (10.0.15).**
- **The security pack names the published support scripts**, with their rights and changes.
## v3.1.10 — a device takes the tier of its most privileged logon, mails name their environment, one path for Community and Pro

### What's new
- **A device takes the tier of the most privileged account that signs in to it.** When a Tier 0, 1 or 2 account signs
  in to a device, the device is classified at that tier; otherwise it keeps the tier of its most frequent user. Accounts
  in the HR and finance groups make their devices Tier 2, so those devices are patched before Tier 3 devices. The check
  is incremental: each run reads only the sign-ins since the last run, and a device's first privileged sign-in is
  enough, so it scales to very large fleets. Each run's log says how many devices were raised and by which kind of
  sign-in; an optional setting lets you leave out named accounts.
- **Every mail names its environment.** The subject and first line start with the environment's kind and name, and the
  body names the tenant, so a mail from one installation is never mistaken for another.
- **Community and Pro install, run and update the same way.** Both editions use the same installer, updater, jobs,
  support access and maintenance tools; only the licensed features differ. A setting is marked Pro only when it belongs
  to a licensed feature.
- **A Community installation can be connected to Invardia, on its own choice.** The installer asks "Connect this
  install to Invardia: health reports + updates on request". Without a yes, a Community installation sends nothing that
  identifies its tenant or its installation.

### Fixes
- **The health report shows that the database statistics are fresh**, with the time of the last refresh.
- **A long step's progress time is kept when the clocks of two services differ by a few seconds**; before, the progress
  could disappear and the step look stalled.
- **The management presentation's file name is always one Windows can save.** A title with characters such as `:` or
  `?` no longer reaches the attachment's name.
## v3.1.9 — a faster end of the CI build, and clearer logs

### Fixes
- **The end of the CI build is much faster on large installations.** Marking every configuration item as built read
  ever more records the further it got, and read each record's document again; on a large installation it took many
  hours. Each part now reads only its own records, and each document at most once.
- **The privilege tier classifier's log says "AI" only when AI is used.** With the daily downloaded catalog (the
  default) the log now says which catalog version gave the tiers; nothing suggests an AI request that was not made.
- **A Risk Analysis warning that every data path failed now names the path that really failed last**, with its
  error, and a failed count used only to time a completeness check no longer raises a warning.
## v3.1.8 — long steps say how far they are, and a ready path for base image security updates

### What's new
- **Every long step shows its progress.** The comparison of vulnerability findings, its paging and writing passes, and
  the CI build's final "mark as built" pass now report how far they are (for example "mark built 140,000 of 310,000")
  at least every few minutes. A long night no longer looks stuck to you or to support.
- **Base image security updates are released the same day.** When Microsoft publishes a patched base image, the
  release is built from the previous version's code on the new image only, tested, and released to every ring; if it
  fails, the installations switch back to the image they ran before.
## v3.1.7 — a current privilege tier catalog for every installation, and runs that never wait on one report

### What's new
- **Every installation tiers roles and permissions from a current catalog.** Every installation now downloads the daily classified catalog by default -- checked before it is used, and
  the last good one is kept if a download fails. Building the catalog yourself with AI stays possible as an opt-in when AI
  integration is on (it adds AI cost); it is never switched on by itself. The catalog's Tier 0 / Tier 1 boundary is fixed by
  reviewed rules, so a permission's tier does not change from day to day.
- **The tier classifier never holds a night.** If the catalog cannot be read or built, the night goes on with the last
  known classification (on a first run, with the shipped catalog) and says so.
- **A break-glass account is always Tier 0**, whatever roles it holds right now.
- **With AI integration on, built-in roles follow your own classification** instead of the shipped list.

### Fixes
- **One report's retries no longer hold a whole run.** When Microsoft's advanced hunting keeps timing out on one heavy
  report, its recovery gets a time budget (90 minutes, a setting); after that, the parts not read are reported as unknown
  -- never as resolved -- the run goes on, and the next run reads that report again in full.
- **The data-health check reports even when runs do not finish**: when its last report is more than a day old and the
  installation is idle, it runs on its own on the stored data.
- **The "bucket count jump" warning only appears on a real jump** in a report's size, not after a query change.
- **An old collection job from before the collection was split is removed after 14 days** even if it was once started
  by hand.
## v3.1.6 — the data-health check never reports a false loss

### Fixes
- **The data-health check no longer reports missing vulnerability data that is not missing.** On some installations the
  check compared Defender's findings with a short read of the stored findings and reported the difference as an anomaly
  ("last cycle was anomalous"), although the findings were stored. It now reads the stored findings of the same
  collection the devices were sampled from, picks each device's record the same way every time, checks that it read
  everything and reads again if not. If it still cannot read everything, that cycle says "the check could not read all
  stored findings -- not a data anomaly" instead of reporting a loss. A real loss is still reported.
## v3.1.5 — the sign-in front of Pro installs on the .NET security update

### Fixes
- **The sign-in front of SecurityInsight Pro carries Microsoft's November security update of .NET (10.0.15).**
## v3.1.4 — rights given through PIM groups are followed at any depth, and a faster device page

### Fixes
- **SecurityInsight follows rights given through PIM groups, at any depth.** When access is delegated in steps --
  a person is eligible in a group that holds no role itself, and that group is eligible in the groups that hold the
  roles -- SecurityInsight follows every step: eligible and active, member and owner, nested to any depth. It covers Entra roles
  (tenant-wide and administrative-unit scoped) and Azure roles at every scope, including roles a group is only eligible
  for, and it applies to workload identities as well as people. The profile shows the way, for example
  "Group <role group> (can activate via <persona group>) -> <role>". A read that fails is reported as unknown, never as
  "no roles". No new permission is needed.
- **Opening a device is fast.** The device page's history and its open items read only that device's rows, so on a
  large installation the page opens in seconds instead of 20-30 seconds.
- **The Community sign-in page is up to date.**
## v3.1.3 — security update of the .NET runtime

### Fixes
- **The web app, the jobs, the MCP server, the updater and the Community sign-in front carry Microsoft's November
  security update of .NET (10.0.15)**, the runtime and ASP.NET Core.

## v3.1.2 — a fast device search, progress you can see, and steadier nights

### What's new
- **Searching a device in the detailed findings view is fast.** Searching for a device name, a CVE or an id in the
  findings list used to read every finding of the collection and could take more than 40 seconds on a large
  installation, sometimes ending in an error page. It now finds the device first and reads only its findings, so it
  answers in seconds. The page says what was searched, and "search anywhere in the text" is still there when you need
  it -- it answers without an error page.
- **Long steps show that they are moving.** A large report, the read of all findings after the reports, the long parts
  of the data sync and the building of the configuration items now report how far they are ("batch 161 of 266").
  You and support see that a long night is moving, not stuck.

### Fixes
- **A brief network failure no longer makes a night longer.** When a connection to the database failed for a moment,
  one part of preparing the views was given up and the rest of the night ran slower. SecurityInsight now tries such a
  connection again a few times before it gives up.
- **"Kept open" is no longer counted as "held".** Findings that were sent to your ticketing system before and are not
  in tonight's data are kept open there until enough complete runs confirm they are gone -- absence is not a fix. These
  rows were counted as "held", which read as rows held back. They are now counted and named on their own: "kept open
  -- not seen this run". What your ticketing system receives is unchanged.

## v3.1.1 — the clean-up of older collections gives way to your database earlier

### Fixes
- **The clean-up of older collections no longer holds your database at its limit.** It used to pause only when the
  database reached 85 % load, and each time it went on it pushed the load back up to near 100 %. Now it pauses at 70 %
  and goes on only once the load is below 50 %. Each clean-up also starts with one part at a time, and it adds more
  parts only while the database stays calm. Collections and your views keep their room, and the clean-up still
  finishes before the next run.

## v3.1.0 — SecurityInsight 3.1: a new platform, a support link you can see, and data you can trust

SecurityInsight 3.1 brings together the work since 3.0. Nothing changes in how you use it, and you do not need to do
anything: your installation updates itself.

### What is new since 3.0

- **A supported platform.** Since 3.0.85, SecurityInsight runs on .NET 10 and PowerShell 7.6, both long-term supported, on
  Microsoft's own images that are kept up to date with security fixes.
- **The Invardia support link.** The job that sends SecurityInsight's health and run results to Invardia support is
  now called "Invardia support link" everywhere you see it. It sends SecurityInsight's health and run results to
  Invardia support, so support can see problems and updates can roll out. One report that cannot be delivered never
  sends you a mail; the Jobs page turns amber only after three in a row.
- **Every error explained on invardia.com.** Each warning SecurityInsight shows has its own page there: what it means
  and who acts.
- **Data you can trust.** A run never waits in silence: the data sync says what it waits on, stops and repeats a part
  that is held up, and goes on. The data sync always goes first; old data is removed when it does not get in the way,
  and in time before the next run.
- **One list of the people who get which mail.** Configuration > Reports and alerts now shows one row per person and a
  tick per report and alert -- ticked means that person receives it, and nothing else decides. Get Started has a new
  step, "Who gets the reports": your current recipients are already filled in, so you check them once and confirm.
  Until you confirm, every mail goes where it goes today. Nobody is put on a list by default.
- **Findings past their due date** are counted at every installation, from the accepted time to fix of each asset type.
- Since 3.0 also: correlation decisions of your own, deleted users handled, reports that are never blank, a fresh start
  of the data that is quick, private installations that check their network first, inherited Azure tags, ServiceNow
  hand-off and management presentations -- each described in the 3.0.x notes below.

### Fixes

- A pipeline step that runs far past its usual time without progress opens a support case at once.
- A safety check in the CMDB step that held nothing back no longer raises a warning.
- A source is reported as behind only when its schedule says it should have been read.
## v3.0.88 — The removal of old data keeps up without getting in the way

### Fixes

- Old data is now removed almost continuously while nothing else runs, instead of in short bursts, and in several parts
  at once -- as many as the database can take, fewer the moment it is busy, so the web app stays responsive.
- It works towards the next scheduled run: when it would not be done in time it widens, and when it still cannot keep up
  it says so and support is told, so a backlog of old rows never grows unseen.
- The data sync still always goes first: while it (or a data out) runs, nothing is removed.
## v3.0.87 — A data sync step never waits in silence

### Fixes

- The data sync could wait for hours without a word when one part of its parallel work was held up in the database, and
  the run then never ended. It now says about once a minute what each part is waiting on and what holds it up. A part
  that makes no progress for 15 minutes is stopped and done again; if it is held up a second time, the step says so
  plainly and the run goes on instead of waiting.
- A pipeline step that runs far past its usual time without progress now opens a support case, so support acts on it
  the same day.
- The data sync comes first: while it (or a data out) runs, the removal of old data waits. The removal goes on, in small
  paced portions, whenever neither runs -- also during the rest of a run -- so even millions of old rows keep going down.
## v3.0.86 — Findings past their due date are counted at every install

### Fixes

- The executive overview's "Findings past their due date" said "not available yet" at nearly every install, because only
  a due date set in Defender for Cloud counted. A finding is now due at its first-seen date plus the accepted time to fix
  of its asset type -- the same rule as the Protection Score within the accepted lifecycle (30 days by default for a
  patch). A due date set in the source still wins, and the table says how the due dates were set.

## v3.0.85 — Moves to .NET 10 and PowerShell 7.6

### Security

- SecurityInsight now runs on .NET 10 and PowerShell 7.6, both long-term supported releases that keep receiving
  Microsoft's security updates.
- The web app and the AI assistant server run on the .NET 10 runtime on the same minimal Ubuntu 24.04 base as before.
- The job images move from Ubuntu 22.04 to Ubuntu 24.04 and carry PowerShell 7.6. They still install the latest Ubuntu
  security updates when they are built, and an image without PowerShell 7.6 is never built.
- The libraries the web app uses move to their current patched versions.

### Changes

- Nothing changes in how you use SecurityInsight: reports, mails, dates and numbers look as before.
## v3.0.84 — Security patch for the container images

### Security

- The web app and the AI assistant server now run on a minimal, patched Ubuntu 24.04 base. Number and time formatting in
  your own language and time zone work as before.
- All base images move to their latest patched versions, and the job images install the latest Ubuntu security
  updates when they are built.
- A .NET library the web app uses moves to its patched version.
## v3.0.83 — Old identities are removed completely

### Fixes

- When SecurityInsight moves to its standard identities, the old identity is removed.
- The update's check of the Invardia support app's access shows the access you agreed to.
## v3.0.82 — Older installs finish their alignment

### Fixes

- An update now removes the old single collection jobs that stayed behind after the collection was split in parts, once
  the new jobs have run and nothing starts the old ones any more.
- An older install now records which Invardia support app it trusts, so its support access is shown correctly. Nothing
  about the app's access changes.
- An install keeps its web app name and address. The update no longer reports the name as something to move.
## v3.0.81 — Large installs finish their runs and stay ready for the next one

### Fixes

- At the end of a run on a large install, the pages now catch up with the new run in steps that report their progress.
  Before, one long silent step at the end could be taken for a hang and stopped, so the pages kept older data and the next
  run and the waiting update could not start.
- An update that waits for a run is now installed right after the run ends, before the pages catch up and before any
  other run starts.
- A run that ended while its runner was stopped is now closed at once, so the next run is not held back.
## v3.0.80 — Deleted users, your correlation decisions, and reports that are never blank and complete

### Fixes

- A user Microsoft Entra ID lists as deleted is no longer shown as an active identity. It is retired at once and its
  findings close as "asset deleted in Entra ID", never as fixed. A user that is restored comes back by itself. If another
  source still sees the account, or its Active Directory account is still live, it stays active. Expect a one-time
  retirement of these identities at the first run after this update; the run log states how many.
- Your correlation decisions (never merge, always merge, keep this id) now apply to the assets themselves, not only to
  the correlation map. An install with no decisions is unaffected. When a decision splits an asset, findings that move
  with it never read as fixed.
- A report whose lookup could not be read now ends as not complete and keeps its last complete result. Previously it could
  finish as complete with some columns left empty.
- A large report that does not fit in one answer now keeps going while it is making progress, and says plainly whether the
  service was briefly unavailable or the report is too large.
- Users synchronised from Active Directory are no longer counted twice in the users count, so that number can fall at
  hybrid installs.
- During a move to the standard identity names, a run that failed for another reason, such as a platform timeout, is no
  longer reported as a problem with the new identity.

## v3.0.79 — A replaced device record no longer shows old vulnerabilities

### Fixes

- When a server is rebuilt or re-onboarded, Microsoft Defender can keep its older device record beside the new one. Its
  vulnerabilities no longer count for the asset once Defender reports the asset through a newer record: an update shown
  as missing only on the old record no longer appears on a server that has it installed.
- Findings that leave this way close as "report changed" with a plain explanation that the device record was replaced,
  never as fixed, so a connected ticketing system does not record a fix that was not confirmed.
- An asset whose only Defender record has stopped reporting keeps its findings, as before.

## v3.0.78 — A template change never holds an update

### Fixes

- When a release would change configuration templates you use, the code update now goes ahead; only the template change
  waits for an administrator to accept it, said in one plain line and shown on the Template releases page. Previously the
  whole update waited.
- If the database setup step fails during an update, the update is still held so new code never runs on an older
  database, but the failure is now reported and the next update run tries again by itself -- nobody has to act.
- Update behaviour is the same whatever the protection level of the installation's guards.

## v3.0.77 — Setup status shows the web app correctly; identity changes finish reliably

### Fixes

- The setup status no longer reports the web app as unfinished while its earlier address is back and the recent address is
  only forwarding visitors for its last few days: the web app is shown as running under its name.
- Moving an installation's managed identities to their standard names no longer stops by waiting for the temporary
  support access it opened itself.

## v3.0.76 — The web app keeps its address

### Fixes

- The web app keeps its name and its address at every installation, new and existing. An installation whose web app was
  recently given a new address gets its earlier address back: the web app is set up again under its earlier name in the
  same place, with the same settings and the same sign-in, and is checked before it is used.
- The recent address keeps working for a few days and sends every visitor to the earlier address; after that it is
  removed. Bookmarks to the earlier address work again straight away.
- Installations that never changed address are not touched.
- A support tool of the support access setup now reports its change correctly once it has been made.

## v3.0.75 — Support tools say what they do

### Fixes

- Support tools say each step as they go. If a tool cannot go ahead, nothing is changed and the tool says why.

## v3.0.74 — The install reports its support access as it is set

### Fixes

- Your install reports its support access as it is set.

## v3.0.73 — A setting for tenants with very many on-premises AD accounts that never sync to Entra ID

### New

- New setting *Exposure Graph: no asset for never-synced AD accounts that are not privileged* (Settings > Collection
  scope & limits, off by default). Some tenants have very many on-premises Active Directory
  accounts that never sync to Entra ID, and the Exposure Graph often lists them with only an account name. In those
  tenants they become hundreds of thousands of assets that nobody manages. Turn this setting on for such a tenant: a
  never-synced on-premises AD account then becomes an asset only while it is privileged (admin count, a critical or
  tier 0/1 AD group, an assigned role, a service account, a sensitive account or a Microsoft criticality level), whether
  it is enabled or not. Only on-premises AD accounts are affected; accounts synced to Entra ID, identities from other
  sources, groups, devices and findings are not. How many accounts were left out shows in each run's log and on the
  Data health page. Existing CIs of those accounts retire at once with the setting as the reason, and their findings
  close as asset retired, never as fixed. Turn it off and the next run records them again.

## v3.0.72 — A report the hunting service keeps timing out on is completed in smaller parts

### Fixes

- A part of a Risk Analysis report that the hunting service timed out on at every attempt used to be asked again at the
  same size, so the same report could stay incomplete run after run. Such a part is now asked again in smaller parts in
  the same run, nothing it held is lost, and the next run starts with smaller parts. A time-out that clears on a retry is
  handled as before.
- A report that has not been complete on several runs in a row is now said as such, with the date it started.

## v3.0.71 — Deleted secrets can be recovered, and faster urgent updates

### Security

- Deleted secrets and keys can be recovered during their retention period.
- The security pack lists the updater's rights.

### Updates

- When a fix must reach your installation quickly, it is now installed within minutes of being marked urgent instead of
  at the next daily update. A release that is not urgent still waits for your installation's own update time.
- The installation keeps the name it has on the vendor portal, and a failed read never clears it.

## v3.0.70 — Support requests arrive on your installation's own queue, and a private install checks its network first

### Security

- Support requests arrive on your installation's own queue, and the queue starts the support job; support access
  follows the rights you grant.

### Updates

- A private-network install now checks everything it needs before it creates anything: the private DNS zones, the
  subnets and their size, your rights on the network and the outbound path. Everything missing is listed at once with
  what to create, and nothing is created until it is there. A check that cannot be read is said and does not stop the
  install.

## v3.0.69 — Invardia support reaches your data during a support case you agree to

### Security

- Invardia support reaches your data during a support case you agree to, at the level you chose; access ends when the
  case closes.

## v3.0.68 — No false 'ran outside the pipeline' warning

### Fixes

- The daily check that every job ran as part of the pipeline no longer warns about the pipeline's own runs. It read
  the wrong part of the database answer, so every run's jobs were reported as having run outside the pipeline. A real
  job started outside the pipeline is still reported.

## v3.0.67 — One sign-in when the web app moves, and the identity move finishes

### Updates

- When the web app moves to its standard name, the old address now sends every page to the new one before anyone
  signs in, so a person signs in once, on the new address. Bookmarks keep working.
- The identity move now finishes: every container of the web app, including its sign-in front, uses the new identity
  after the switch and keeps using it on every later update.

## v3.0.66 — The update's sign-in check waits for Microsoft Entra

### Updates

- The update's check that SecurityInsight keeps its own sign-in set up reads its change back a few times over about
  half a minute, because Microsoft Entra can still answer the old value right after a write. The check no longer fails
  when the change has been made.

## v3.0.65 — Every SecurityInsight identity gets its standard name

### Updates

- Every update now reports, per role, whether the identity SecurityInsight runs as carries its standard name
  (`id-si-<role>`).
- Installations created before the standard names move to them, one role at a time: a new identity is made, given
  every right the old one holds, read back, put in use and proven; only then the old identity's rights are removed and
  it is deleted. The database access of the old identity is removed only after the new one holds all of it. The move
  is switched on per installation; until then the update only plans it.
- The SQL administrators group is renamed in place to its standard name (`grp-si-sql-admins`), with the same members;
  new installations create it under that name.

## v3.0.64 — Updates, support setup and runs no longer get in each other's way

### Updates and support

- A support setup step no longer starts the database setup job while an update is running; it says to start it
  after. Each update now reads only its own run of that job, so a parallel run can never hold an update. A database
  answer that picks the job as a deadlock victim is retried.
- Stopping a run and updating now checks again, right before the update starts, whether a run has started in the
  meantime, and warns when the next scheduled run is only minutes away. An update started by hand waits for a run that
  has just started instead of cutting it short.

### Pipeline

- When a run starts, a short network error while reading the settings is retried a few times before the run stops.

### Data

- `Reset-SIData.ps1` retries a temporary refusal (including a busy audit log) instead of stopping, and empties the
  tables in a few batches instead of one statement per table.

## v3.0.63 — The web app moves to its standard name, and keeps its sign-in set up

### Updates

- SecurityInsight keeps its own sign-in set up across updates; where the update may not do this itself, it says which
  support step is needed.
- Installations whose web app still carries the older name move to the standard name `ca-si-web`. The update creates
  the new app beside the old one, adds its sign-in address, and checks that it answers. Then the old app sends every
  page to the new address, so bookmarks keep working. The old app is removed only after the first person has signed in
  on the new one. An installation with a custom domain or a custom public address stops before that step and says so.
- The database setup job now records which Invardia Support app the installation trusts.

## v3.0.62 — The web app keeps its database access during an identity change

### Updates

- The web app keeps its database access during an identity change, also when it has more than one identity.

## v3.0.61 — Merge and split decisions on correlation suspects are saved again

### Web app

- Saving a merge or split decision on the correlation suspects page failed: the web app was not given the right to
  write those decisions to the database. The update now gives it that right, so decisions are saved and can be undone.

## v3.0.60 — The fresh start of the data empties every table the quick way

### Data

- `Reset-SIData.ps1`: a paused index build on a table (the index build pauses while a run is going) made the database
  refuse the quick empty, and the script then deleted the rows in small batches -- hours on a large table. It now stops
  that paused index build first; the index is built again later. Batches are used only where another table's key holds
  the table; any other refusal stops the script, and running it again goes on where it stopped.

## v3.0.59 — Every setting you never changed now has its default, also in the containers

### Settings

- A setting that was never stored now always takes its shipped default when a job starts in a container. Before, a few
  settings had no value at all in that case. This mattered for two identity settings that are on by default: the
  on-premises AD accounts that were never synced to Entra ID, are disabled and are not privileged, and the groups that
  Entra ID no longer has, are left out of the assets. Installations that never stored these two settings did not leave
  them out.
- **What you will see once:** at an installation that never stored these two settings, the first run after this update
  leaves those accounts and groups out, and retires their existing CIs with the setting named as the reason. This is the
  default your installation already had; it is now applied. To keep them, turn the setting off on the Settings page.
- The privilege tier classifier rebuilds its role catalog once after this update (one extra AI pass), because its saved
  settings now read the default explicitly.

### Data

- New support script `Reset-SIData.ps1`: a fresh start of the data at an installation that asks for one. It empties the
  data (assets, CIs, findings, history and their run records) in place and keeps the installation itself: settings,
  templates, the audit trail, users, roles and grants. It shows a plan first, refuses while a run or an update is going,
  and reads back the result. The identity ids are kept unless asked for.

### Data out

- The progress line of an output now says "rows to read" when it estimates from the data, and "planned" only when it
  estimates from the last batch. Before, a first estimate from the data read as the number of rows to be sent.

### Updates

- When the web app's sign-in still requires an assignment and the update may not change that, the update now names the
  published script to run, with both ids filled in.

## v3.0.58 — The data sync no longer slows to a crawl at large installs

### Data sync

- The step that tracks each finding's lifecycle works through the findings in key ranges. At a large install every range
  read the full list of retired assets, whatever its size, so each range cost about 8 seconds. The range size then shrank
  to a single key and stayed there, and this one step could take a day or more. Each range now reads only the assets it
  needs, and the range size takes a fixed cost per range into account, so it grows back to thousands of keys per range.

## v3.0.57 — A stuck job no longer holds back the daily run

### Pipeline

- SecurityInsight now notices when one of its own jobs is still listed as running but shows no sign of life: an update,
  a pipeline run or a clean-up of old data. Such a job is stopped, and the waiting run starts. A job counts as stuck
  15 minutes after it last reported that it was working, or 30 minutes after it started if it never reported. A job
  that is still working is never stopped. Before, a stuck update or run could hold back the daily collection for many
  hours or even days.
- When building the CI list, a temporary answer from the database while saving asset ids is now retried on a new
  connection. Before, one such answer could end a long build and the work had to start again.

### Support

- The update again makes sure the queue that carries support requests exists. For the last few days it warned on
  every run that the queue could not be checked.

## v3.0.56 — One moved asset no longer holds back every vulnerability close

### Vulnerabilities

- When an asset's identifier moves to another CI and the correlation keeps both CIs, a finding stored under the old CI
  could not be matched with certainty. Before, a single such finding stopped every close in the whole run. Now only the
  CIs concerned are held for that run, and nothing on them is opened, updated or closed. Every other finding opens and
  closes as normal. The run's warning names the CIs and the findings.

### Setup and updates

- The database setup step can run its grants alone: users, memberships and grants, with no procedure, schema or setting
  changed. It may therefore run while a pipeline run is in progress.
- Moving an install to its new identity names now counts a schema the new identity owns as already carrying the old
  identity's rights on it, so the move's read-back is complete.

## v3.0.55 — The database setup step finishes in one run

### Setup and updates

- On an install with the optional Support app, the database setup step now prepares the support tables in the identity
  database before it gives the engine and the update their roles there. The first run of the step therefore succeeds
  and reads everything back, where it used to need a second run.

## v3.0.54 — An update waiting at the end of a long run is no longer missed

### Pipeline

- A run keeps its hold on the install for the whole run, including the long work at the end. An update that is waiting
  is therefore always started right after the run ends, and never left for the next night.
- The database statistics are refreshed once, after the run's results are published, so the pages are fast as soon as
  the new results show.

### Setup and updates

- The update finds the Support app by itself when it keeps the database setup step's permissions in place.
- The index build step, the database setup step and the update connect through the same retrying connections as the
  rest of the product. A short network or sign-in hiccup no longer stops them.

## v3.0.53 — The database setup step keeps itself working, and a missing Defender licence is said plainly

### Setup and updates

- The database setup step keeps its database rights after every update: its membership of the SQL server's admin group
  is checked and read back before the step runs, and the update renews a time-limited membership before it ends; a renewal that fails while the membership is still valid is
  a warning, never a stopped update. A step started right after a new membership waits for it to take effect.
- Moving the SQL server's admin from one group to another is proven by a sign-in through the new group, and rolled back
  automatically when that does not succeed.
- Every update turns on background statistics in each product database, so a page never waits for the database to
  refresh one.
- The support step uses your own Support app. The setup step's lines now reach the install's log
  workspace.

### Risk analysis

- A report whose Defender table is not in the tenant (for example without Defender vulnerability management) is shown
  as not applicable again, even when Defender does not name the missing table. A real query problem still fails the
  report on its first try.

## v3.0.52 — Pages stay fast after every run

### Pipeline

- At the end of every run the pipeline brings the database's statistics up to date for the tables the run rewrote, before
  the pages move to the new run and again after their copies are refreshed. Pages are planned on current figures and never
  wait for the database to update a statistic while you look. It changes no data; if it cannot run, the run still completes
  and the log says so in one line.
- New installs set the database to update a stale statistic in the background, so a page read never waits for it.

### Web app

- A device's close-loop list reads only that device's findings, whatever the database's statistics say (it could read the
  whole findings table for one device and take more than a minute).

## v3.0.51 — Fast views, and an update never makes the web app hang

### Web app

- Every view reads narrow indexes and stored columns instead of each row's full source record. The navigation, the data
  check every page makes, the device page, a CI's findings and daily history, the Summary view, the correlation figures,
  the audit trail, the guard events and the change history answer in a fraction of the time they took, also while a
  pipeline run is going. Every rewritten view was checked to show exactly the same rows as before.
- A built-in check now refuses any new or changed view that would read the full source records or scan a large table, and
  the web app writes one log line for any page read that takes two seconds or more.
- While an update changes the database, the web app answers at once with a short "SecurityInsight is being updated"
  notice and comes back by itself, instead of hanging. Its health probes no longer touch the database.
- The device page names each finding from the published run.

### Pipeline

- The findings per CI are compared by their content in one read per record: a step that read far too much at a large
  install is many times faster, with the same results.
- The run's time is no longer stored inside each finding's record, so a finding that did not change is not rewritten on
  every run. What SecurityInsight sends to SQL and ServiceNow is unchanged, byte for byte.
- The large source records are kept outside the table rows, so every other read of those tables reads far less.

### Updates and telemetry

- An update no longer re-creates unchanged database procedures and triggers, so tables read at sign-in are not locked
  while it runs.
- A run record that could not be sent to Invardia is kept for up to seven days and sent later, in paced rounds.
## v3.0.50 — The private build pool is never removed

### Updates

- On a private install, an update no longer removes the image build pool to change its size class. A pool of another
  size class keeps it and only goes back to no agents between builds (read back). Removing and re-creating it could leave
  the install without a pool, so that no update could build its images.
- A build pool made by setup or an update starts with one agent (Azure does not create a pool with none), and is then
  scaled to no agents between builds and read back.
## v3.0.49 — One stable CI per machine, every CI state told to ServiceNow, and users' sign-in methods in full

### Configuration items

- A CI's id is stable: an id that was merged into another CI is never used again. A record that still points at it now
  builds the CI it was merged into, and a CI that came back after a merge is retired once, as merged into the right CI,
  with its findings moved there. Nothing is deleted.
- Every CI that is not active is sent to ServiceNow with its state and a plain reason (for example "merged into <id>
  (<name>) -- the same machine; use that CI", or "not seen since <date>"), and the CI that replaces a merged one names it.
  A CI is never dropped from what SecurityInsight sends. CIs that were sent as retired without a reason are sent once
  more, with it.
- Exposure Graph keeps listing machines long after they are gone; a device or Azure resource that only Exposure Graph
  still lists now goes "not seen" and is retired after its grace period, and Exposure Graph no longer keeps a CI active
  when the source it mirrors stopped seeing it. Accounts are not affected: a dormant account stays, as a risk to report.
- The SQL Server resource of an Azure VM is a linked child of the VM's CI, never offered as the same machine.
- A Defender device without a name gets a generated name, so no CI is nameless.
- On the first build after this update every CI is rebuilt once.

### Identity collection

- Every user's sign-in methods in full -- each method with its details and the device a Windows Hello or Authenticator
  key lives on (linked to that device's CI) -- read in the background by its own job, privileged users first, then users
  whose methods changed. Collections never wait for it. A setting chooses who is read (every user, privileged only, or
  none); the first full read of a large tenant takes many hours, later runs read only changed users.

### Private installs

- An install with a private registry scales its image build pool up only while it builds, and back to none after, so it
  costs nothing between updates. The heartbeat reports the pool's size.
- Building indexes on large tables is its own job, and pauses the moment an update waits -- the update never waits for it.

### Web app

- The Assumptions page shows every collection-scope setting with the value in force.
- An asset's close-loop table names each finding (title and kind: CVE, recommendation or certificate) and counts every
  item.

## v3.0.48 — Updates never stop a running pipeline, and a faster identity read at large tenants

### Updates

- An update never cancels a running pipeline any more. It waits for the run to end and is installed between two runs; a
  waiting update still goes first. Before, an update that had waited 6 hours cancelled a run that
  started on an older version, also after its Risk Analysis had finished.
- An update now waits up to 90 minutes for its image build. An install with a private registry builds inside its own
  network, which can take longer than the 30 minutes allowed before.

### Identity collection

- With "skip on-premises accounts that were never synced, are disabled and are not privileged" on, those accounts are now
  left out in the Exposure Graph query itself instead of being read and then dropped. At a large tenant this reads far
  fewer nodes. Any account with a sign of an Entra ID or of privilege is still read and decided as before; the log says
  how many were not fetched.

## v3.0.47 — A new install's first collection runs Risk Analysis without waiting

### Pipeline

- On a new install's first collection, the merged assets are shown as soon as the asset build has finished. The run
  waited for that step before it went on, so at a large tenant Risk Analysis and every later step stood still for
  hours. It now runs beside the rest of the run: Risk Analysis starts at once, nothing that needs the data sync starts
  before it has ended, and the data sync runs again at its own place as before.

### Invardia support

- The support status shows which databases have support access set up.

## v3.0.46 — Every download verified, and short support sessions

### Install

- The Community installer checks every download before it installs it.

### Invardia support

- A support session lasts at most 8 hours.

### Database setup

- The database setup job now finds the identity each part of SecurityInsight signs in as, also while an install is
  moving to new identity names.

### Wording

- Comments in the shipped scripts use plain wording; a test keeps it that way.

## v3.0.45 — Nobody needs database admin rights any more, and the support level applies to every SecurityInsight database

### Database setup without a person

- **SecurityInsight has its own database setup job that creates and checks every database user and right the product
  needs** — for the engine, the updater, the web app, the MCP server and asset tagging. A new install starts it and
  waits for its result. Every update keeps it in place and runs it before installing new code; if it fails, the update
  waits and your installed version keeps running. For an existing installation, add the database setup job's identity
  to your SQL admin group once; after that every update runs it. The scripts that did this by hand remain available as
  a fallback.
- Asset tagging's database access is now given by the update itself.
- Two manual database scripts are no longer needed for the Pro database: every update applies those tables.

### Invardia support

- The support level you set in the Invardia portal applies to every SecurityInsight database.
- The request queue Invardia support uses to open a session is now created by the update at every install.

### Web sign-in

- The web app runs behind sign-in front 1.4.5 (wording in its code only; no change in behaviour).

## v3.0.44 — Two identity scope settings on by default, and the same install lines everywhere

### Changed defaults

- **Exposure Graph identities without an asset are now left out by default.** Two
  settings in Settings > Collection scope & limits are now on:
  - *No asset for never-synced, disabled AD accounts*: an on-premises AD account that was never synced to Entra ID
    becomes an asset only while it is enabled or privileged (an admin count, a critical or tier 0/1 AD group, an
    assigned role, a service account, a sensitive account or a Microsoft criticality level).
  - *No asset for groups Entra ID no longer has*: a group with an Entra object id becomes an asset only while Entra ID
    still has it (active or in its deleted items). Nothing is decided when the group list could not be read completely.

  An install that never chose a value takes the new default on its next run (applied from 3.0.59); a value you chose
  is kept. What is left
  out is counted on the Data health page ("Left out by your choice"); the existing assets of such accounts and groups
  retire with a reason naming the setting, and their findings close as asset retired, never as fixed. Accounts synced
  to Entra ID, devices and findings are not affected. Turn a setting off and the next run records them again.

### Install

- The two install lines are now the same in the README, the release notes, the release page, the documentation and
  the installer's own help: Community downloads from the latest public release, Pro and the trial from invardia.com,
  and line 2 is the same for both.

## v3.0.43 — Reports that no longer go missing on large tenants, bigger jobs for the heavy steps, and the support level set in the Invardia portal

This release carries everything of 3.0.42 (which was not released to every installation) and two more fixes.

### Report fixes

- On a large tenant, a few Risk Analysis reports (attack paths and administrator sign-ins to devices) could end
  incomplete because Log Analytics was briefly short of memory while it built the lookup of each asset's CI. SecurityInsight
  now waits and asks again in that case, and builds such a lookup in parts where each part reads only its share of the
  CIs. The rows are the same; the reports complete.
- The device vulnerability reports (missing CVEs, recommendations, end-of-support software) now return their rows on a
  tenant whose Defender has the vulnerability data but no device inventory table (for example Microsoft Defender for
  Business). Before, one optional lookup of the device name failed the whole report. On a tenant with the device
  inventory the rows are the same as before, and every open finding keeps its history.

### Stability fixes

- The heavy jobs (the collections, correlation, Risk Analysis, the data sync and vulnerabilities) now run with at least
  4 CPU / 8 GiB. Every update raises an existing install's heavy jobs to that size; a job is never made smaller.
- A collection whose run was stopped by an update, by support or by a person is now reported as partial, with that reason,
  instead of failed. Only a run that itself failed reports a failed collection.
- Stopping a run and updating is one checked step, with a read-back after each part.
- The one-time cut-off now reads its own setting back correctly.

### Support access

- The level of access the Invardia Support app has (none, troubleshoot or setup) now follows the level you set in the
  Invardia customer portal. The updater reads it from Invardia on every run and applies it; a level you lower or remove in
  the portal is applied the same way.

## v3.0.42 — Device reports on Defender for Business, a stopped run is no longer "failed", and the support level set in the Invardia portal

### Report fixes

- The device vulnerability reports (missing CVEs, recommendations, end-of-support software) now return their rows on a
  tenant whose Defender has the vulnerability data but no device inventory table (for example Microsoft Defender for
  Business). Before, one optional lookup of the device name failed the whole report and it showed no rows. On a tenant that
  has the device inventory, the rows are the same as before, and every open finding keeps its history.

### Pipeline fixes

- A collection whose run was stopped by an update, by support or by a person is now reported as partial, with that reason,
  instead of failed. Only a run that itself failed reports a failed collection. The last complete collection shown stays the
  one you can see.
- Stopping a run and updating is one checked step, with a read-back after each part.
- The one-time cut-off now reads its own setting back correctly.

### Support access

- The level of access the Invardia Support app has (none, troubleshoot or setup) now follows the level you set in the
  Invardia customer portal. The updater reads it from Invardia on every run and applies it; a level you lower or remove in
  the portal is applied the same way.

## v3.0.41 — A one-time fresh start for large installs, and a private AI account on a private install

### Correlation

- On your request, a one-time cut-off can be set: from the next collection of each source on, the
  records collected before the cut-off are no longer taken into the CIs, and a CI that only those older records built is
  retired, with the cut-off named as the reason. Nothing is deleted. It is meant for a fresh start of a large install whose
  older collections hold records that are no longer wanted. The script shows how many CIs would retire before anything is
  set, and records who set it and why.

### Install fixes

- On a private installation, the optional AI account is private, or AI stays off and setup says why.

## v3.0.40 — Inherited Azure tags in every collection mode, and safer installs

### Azure fixes

- Azure records collected in parts (a producer with workers, the mode of larger installs) now carry the tags they inherit
  from their resource group, subscription and management groups, as single-job collections already did. The tags are
  read once per collection, tenant-wide, and the log says how many of each were read.

### Install fixes

- The install creates the web app's Key Vault key for its sign-in keys and gives the web app its right to use it, then
  reads both back, so a new install no longer waits for its updater (which may not give that right). Where the person
  installing may not assign roles, the grant is listed as a task and the install goes on.

## v3.0.39 — Collection runs only inside the pipeline

### Pipeline fixes

- The Endpoint, Identity and Azure collections each ran a second time a day on a timer of their own, outside the
  pipeline. That extra collection belonged to no run. Now a collection that is a step of the pipeline is started only by
  the pipeline: the update takes the extra timer away (and reads it back), and a timed start is skipped with one line in
  the log. Installs that run their jobs on their own schedules keep their timers.
- The Jobs page shows these three collections as their pipeline steps again; saving the pipeline keeps them.
- The verification job now checks that every collection ran inside the pipeline or was started by a person, and warns
  about any that did not.

## v3.0.38 — A private install's replies find their way back, and two editions never share a resource group

### Install fixes

- A private install connected to your hub network can now be given the address ranges your people browse from and
  your hub firewall's private IP. On a network SecurityInsight creates, it then adds the route that sends replies back
  through your firewall (and reads it back). Without that route the web app times out from your own network even when
  DNS and the peering are right. On your own network nothing is changed: the network hand-off names the route your
  network team adds. The two questions are asked only when a hub network is given.
- When the resource group already holds the other SecurityInsight edition, the install stops before it creates anything
  and asks you to choose another resource group name.

## v3.0.37 — New installs get short, standard names

### Install fixes

- A new install names its resources the short, standard way: the resource group rg-si, the workspace log-si, the
  collection endpoint dce-si, the Container Apps environment cae-si and its network vnet-si (in the install's own
  resource group). The resources whose names must be unique across Azure end in six characters derived from the install:
  sql-si-, kv-si-, stsi and acrsi followed by those characters. They stay the same on every resume and re-run.
- Names you choose still win. An existing install, a resume of one and every update keep the names they already have;
  nothing is renamed.

## v3.0.36 — A private install finishes cleanly

### Install fixes

- On a private install, the final health check reaches the database through its private endpoint.
- Adding a member to a group SecurityInsight has just created now waits for Microsoft Entra to know the group (up to five
  minutes, said in the log) and reads the membership back, instead of stopping with "does not exist".
- The support-access step ends ok on a fresh install: its consent part is skipped in a database that does not yet carry
  the support tables, and the next step adds them.

## v3.0.35 — Inherited Azure tags are stored, and a permission the installer cannot read no longer stops it

### Azure fixes

- Every Azure record now carries the tags it inherits from its resource group, its subscription and its management
  groups, each with the level and the name of the container it comes from (the nearest one wins when a tag is set at
  several levels). Before, these were read only when a classification rule used them, and management-group tags were
  not read at all. They are read tenant-wide, one read per level, and a level that cannot be read is said by name.

### Install fixes

- When the installer may not read or assign a permission outside SecurityInsight's own resource group (for example at
  the tenant root), that grant is listed as a task for someone with the rights, and the install continues with a
  warning. Only a failure inside SecurityInsight's own resource group stops it.

## v3.0.34 — A new public install gets past its Key Vault

### Install

- A new public install no longer stops at the workspace step with a Key Vault error. Private installs are unchanged.

## v3.0.33 — A private install's build machines get their outbound path

### Install

- On a private install, the subnet that SecurityInsight creates for its private endpoints is given outbound access,
  read back, so the container registry's build machines can start (new Azure subnets have no outbound access by
  default). This is outbound only: nothing becomes reachable from outside.
- Before the build agent pool is made, its subnet is checked for an outbound path. On a network you provide that has
  none, the install stops with the one step your network team takes, instead of making a build pool that cannot start.
- An update repairs a private install whose build pool does not run.

## v3.0.32 — A private install waits for its build agent pool

### Install

- On a private install, the container registry step waits for its build agent pool while Azure creates it in your
  network (up to 30 minutes, with a progress line every minute), instead of stopping and asking for the install to be
  run again. A pool that Azure left failed is made again on the next run.

## v3.0.31 — A private install builds inside your network

### Install

- A private installation builds and keeps its updates inside your network; the private endpoint and DNS zone it needs
  are checked from the install machine and listed for your network team.
- A private install uses an internal Container Apps environment; one already in use is never removed automatically.
- Resuming an install downloads the release again when the one downloaded before is another edition or version.
- The install shows the released version it installs, with no old product names, release-candidate labels or cost
  figures in its output.

## v3.0.30 — Old rows are removed during runs, duplicates are merged, and Pro installs open straight from Invardia

### Install

- A SecurityInsight Pro install without its licence yet waits for the licence at the licence step, instead of stopping
  with an error. The licence then arrives through the updater.

### Data and runs

- Old finding rows that are no longer needed are now removed while a run is going, paced by the database's load. Before,
  this clean-up only ran between runs, so at installs whose runs follow each other it never ran and the database grew.
- An asset record that SecurityInsight first stored under a temporary key, and then again under its lasting key, is now
  merged at once: the copy is retired as merged, also in the ServiceNow hand-off. A new install's first run waits until
  the lasting keys are ready, so it does not create such copies.
- A database connection that the driver recovered mid-statement, or a database briefly unavailable, no longer fails a
  run step: the statement is sent again where that is safe.
- A full database now has its own report cause and step, and a failed step names its error instead of "unknown".
- The web app's key check says "not known" when it cannot read the key's permissions, instead of reporting a problem
  that is not there.

### Status reports

- Each install reports its web app's address in the form Invardia reads, so the "Open SecurityInsight" link appears in
  Invardia's overview and in every support mail about the install.
- Each install reports the state of its one-time setup steps, each from a check that ran at the install. A step that
  could not be checked is not reported.

### Releases

- Every release hands Invardia its install parameters, the API and MCP reference (generated from the code), the docs
  pack and its release notes, so the portal and invardia.com show them for the version you run.
- Each script's documentation names its file, so every published script shows its documentation page.

## v3.0.29 — A clean package, a complete hand-over, the Key Vault always in the right shape

### Install

- The Key Vault is set up with its network settings from the start, and they are read back. That holds whether the
  install creates it, takes back one deleted earlier (with its keys and secrets) or finds it already there. On a
  private install this keeps Azure's trusted services able to manage the vault's
  keys.
- Re-installing over a deleted SecurityInsight Key Vault now takes it back, instead of stopping on the deleted vault.
- The region check tests with the same settings the real resources get, so a policy in your subscription that requires
  those settings no longer refuses the check.

### Releases

- The support scripts come as one complete set: a checksum for every file, and the documentation with the same
  version.

## v3.0.28 — The install checks the region first

### Install

- Before anything is created, the install asks Azure whether your region takes new resources in this subscription. If
  it does not, it stops at once and names nearby regions that do. A policy that refuses the check is reported, never a
  stop.
- A private install reads each private endpoint's address from its network interface, the one place Azure always
  fills in.

## v3.0.27 — Install in two lines, everywhere

### Install

- The Community edition installs in two lines: line 1 downloads the installer from the latest GitHub release, line 2
  runs it with your tenant and subscription. No git clone and no config file.
- The README, the script help and the docs show the same two lines, with only the parameters an install uses.

## v3.0.26 — Pro installs from Invardia, and the install fixes of 3.0.22-3.0.25

### Install

- The Pro install line from invardia.com now gets the Pro package from Invardia (signed and checked); you sign in
  once. The Community line keeps GitHub.
- Includes the install fixes of 3.0.22-3.0.25: a Pro install without a licence starts, a new subscription's quota is
  not a stop, a second run in one window signs in again, and the person installing gets their data roles.

## v3.0.25 — The install gives the person installing their data access

### Install

- The install grants the person who installs (a user, not an app) the data roles on the new workspace, storage and Key
  Vault -- Azure refused them before because they were asked for as an app.

## v3.0.24 — Running the install again in the same window signs you in

### Install

- A second run of the install in the same PowerShell window signs you in again instead of stopping with "You are not
  signed in".

## v3.0.23 — The install goes on in a new subscription

### Install

- In a subscription where Container Apps was never used, the install no longer stops at the quota check (Azure shows
  "0 of 0" until the install registers Container Apps): the quota is checked when the environment is created.
- Running the install again in the same PowerShell window signs you in again instead of stopping at the subscription check.

## v3.0.22 — The Pro install without a licence starts

### Install

- The Pro install from invardia.com (no licence yet) no longer stops at "Check the tenant and subscription": it deploys the
  whole environment and waits for the licence, as intended.

## v3.0.21 — One install command, every setting a parameter

### Install

- SecurityInsight installs with ONE command line: every setting of the guided install is a parameter (what you leave out
  keeps its default), so the install runs unattended and reports each step as it goes. Only the tenant and the
  subscription are required.
- An install needs no licence: it deploys the whole environment -- engine jobs, database, web app and updater -- and runs
  nothing paid until the licence is assigned to the installation; then it takes its licence and install key by itself.
- A stopped install continues with the same command and -Resume.

## v3.0.20 — Tags your Azure resources inherit, tags in ServiceNow, and an easier CI page

### Tags

- An Azure resource now also carries the tags of its resource group and subscription that it does not set itself, each
  marked with where it came from. The resource's own tag wins over a parent's, and the resource group's over the
  subscription's. Many resources have no tags of their own, so this fills in owner, application and purpose for them.
- Every tag of a CI -- its own first, then the inherited ones -- is also available as one field, for rules, reports and
  connectors.
- The ServiceNow CI hand-off offers three new columns at the end: all tags, own tags and inherited tags, each sent as
  "name = value; ..." text (an inherited tag with "(resource group)" or "(subscription)"). Your ServiceNow team adds the
  columns (long text) to the import table and the transform map; until then ServiceNow ignores them.
- Every CI is rebuilt once on the first build after this update, so the new tag fields reach all of them.

### The CI page

- Tags show their values ("name = value"), not only their names.
- Field names stay on one line, every small table's columns can be made wider or narrower (drag the edge, or the arrow
  keys; double-click resets), and the field sources table shows each field's value.

## v3.0.19 — Old collections are cleaned up while runs go, and every update sizes the jobs again

### Database housekeeping

- At an install whose runs go back to back, the rows of older collections are now removed while a run is going too,
  instead of only when nothing runs. The removal waits while the database is busy and gives way at once to a ServiceNow
  send, so a run and the send are never slowed by it. The newest two complete collections and the published one are
  never touched.

### Updates

- Every update checks the CPU and memory of the jobs and the web app again, and raises one that is too small for your
  tenant. Until now only a new install did this.

## v3.0.18 — Cleaner assets: one CI per machine, a choice of what goes to ServiceNow

### Assets and correlation

- A domain-joined computer's Active Directory account is no longer a second device CI beside the machine itself: it is
  linked to the device it belongs to.
- A data-quality check finds devices that are probably the same machine (the same name, or a shared hardware id) but
  were kept apart. They are listed for a person to decide "same machine" or "not the same"; the decision is kept and used
  by the next build.
- An organisation can choose to leave out Active Directory accounts that were never synced and are disabled, and groups
  that no longer exist in Entra. Both choices are off by default; privileged accounts are always kept.
- A device whose source reports a placeholder name (such as "dummydevicename") takes its name from another source, or a
  clear generated name ("unnamed-device-" and a short id); a placeholder name never joins two devices. Every CI is
  rebuilt once with this release so existing CIs take their new names.
- An asset proven deleted (in Entra ID's deleted items, a delete in Azure's resource changes, or a removed Intune device)
  can be retired at once instead of after 30 days, with its open findings closed as "asset deleted". Only a proven
  deletion counts; an asset that is merely missing keeps the usual waiting time. One switch per source, all off by
  default; a restored object comes back with its findings.

### ServiceNow and the other outputs

- The ServiceNow configuration items can be limited by asset type and operating system in the connector's scope, so,
  for example, mobile phones stay out while Windows, Linux, IoT, network devices, printers, macOS and Azure resources
  go.
- The ServiceNow check counts the configuration items it would send without a database error.

### The web app

- The CI list's lifecycle filter (active, not seen, retired) is in both filter panels.
- Small fixes: page texts name menu paths the same way everywhere.

### Community edition

- The Community release carries the source of the web app's sign-in front, so a Community installation builds it
  from the release itself.

### Updates

- The updater keeps its timers and its installation id in step with the installation, and reports the hand-off's
  progress in its status.

## v3.0.17 — A faster, visible hand-off to ServiceNow

### ServiceNow and the other outputs

- The vulnerable items are built about three times faster: each finding is decided before it is shaped into a row,
  and only the findings that get a row are shaped.
- The pass over closed findings reads only the ones that were sent before, when the scope leaves the others out --
  on a large installation hours less, with the same rows sent.
- Progress while it sends: the phase, the rows sent of the rows planned, the rows held and the time left, in the log and
  in the database once a minute. A send without progress for 10 minutes says so; it never stops the send.
- A send that ServiceNow refuses, or that is held, says so at once and stops; nothing is counted as sent that was not.

### Invardia

- The installation names itself to Invardia by its lasting installation id on its status reports, the update check and
  the licence request, and shows its hand-off progress in its status.

## v3.0.16 — Vulnerable items reach your own ServiceNow staging tables

- Vulnerable items now reach your own ServiceNow staging tables, whatever their name. SecurityInsight still sends only to
  staging tables, never straight into ServiceNow's own record tables.
- A value longer than its ServiceNow column now holds only its own row: the other rows are sent, and the held rows go
  once the column is wider. The run names the column, the longest value and up to five held records. Before, one such value
  held the whole hand-off.
- A vulnerable item's identifier longer than 100 characters (a long attack path) is shortened the way the ServiceNow
  staging specification describes -- its first 59 characters, '~' and a hash -- so it fits the 100-character column.

## v3.0.15 — ServiceNow sends without waiting for the data sync

### ServiceNow and the other outputs

- The data out (ServiceNow and the other outputs) runs as its own job. It starts as soon as the newest collection's
  findings are stored, so the push no longer waits for the rest of the data sync. A resend is a start of that job: it
  takes minutes, not a full data sync. An installation without the new job keeps sending from the data sync as before.
- A data sync started on its own no longer clears old collections before it sends.

### Housekeeping

- Old collections are removed in the background only while no run, data sync or data out is going, a little at a
  time. Progress is shown in the status. The newest two complete collections are always kept.

### Mail

- The technical owners' monthly review mail is sent again. In 3.0.13 and 3.0.14 it stopped while its subject was built.

## v3.0.14 — the ServiceNow push sends its rows

- The CI hand-off and the vulnerable items reach ServiceNow: in 3.0.11 to 3.0.13 the push stopped before it wrote a row,
  because part of it could not be found when the data sync ran it. The next push sends everything that is due.

## v3.0.13 — security strengthened

- **Security strengthened.** The web app and the AI assistant carry the security improvements of this release.

## v3.0.12 — security hardening

- **Security strengthened.** Everyone signs in once more after the update.
- Error messages on pages say what you can do.
- AI summaries use your Azure OpenAI service, directly or through an Azure API Management gateway in front of it.

## v3.0.11 — the ServiceNow push no longer stops with a database error, a faster Detailed risk analysis

### ServiceNow

- The CI hand-off and the vulnerable items no longer stop with a database error, as both did in 3.0.10; the next push
  closes the batches that stayed open as failed and prepares their rows again.

### Risk Analysis

- The Detailed risk analysis reads its results once after the reports instead of twice: the key figures are counted in the
  same pass as the AI summary, with the same numbers as before. On the largest installs this saves hours of the step.

## v3.0.10 — the data sync's counts, the ServiceNow hand-off, management presentations

### The data sync

- The finding lifecycle's counts reach the run again: what was new, seen again, reopened and closed is in the log, the
  run record and the mail, and the one-time clean-up of stale open findings runs. Before, a data sync on 3.0.9 said that
  nothing was closed after its closes were written.

### ServiceNow

- The CI hand-off to ServiceNow is prepared from every run.
- The check before each send no longer needs ServiceNow's table list; without it only the column check is left out,
  with a warning.
- A refusal says what ServiceNow said. A role ServiceNow names is said as its word; when it names none, the message says
  which access SecurityInsight usually needs there, never as if ServiceNow had said it.
- "For your ServiceNow team" lists the complete set: the user SecurityInsight signs in with, every role it needs, the
  access settings of each staging table, and every call SecurityInsight makes to the instance.

### Runs

- A pipeline step whose container stops before SecurityInsight starts in it is started again once. Only the step's own
  run log counts as proof that it ran, not another job's log in the same minute.
- The column fill check says what it measured: a value on a smaller share of the report's rows. Rows that had the value
  and left the report are no longer reported as blank columns.

### Management presentations

- A wizard builds a PowerPoint presentation from the Executive report, and the monthly management pack is attached to
  the management summary mail.
## v3.0.9 — stability for large installs, the Risk Score in columns, a one-line install

### Updates reach every install

- A waiting update now goes first: while an update waits, the pipeline starts no new run and the scheduled collections
  hold, so the update installs when the current run ends. After six hours of waiting, the update ends a run that started
  on an older version itself, installs, and the next run starts on the new version. A run of the new version is never
  ended.
- A pipeline step whose job ended on its own (for example after a broken database connection) is now closed by the
  pipeline, so the run goes on by its normal rules instead of holding the install.
- Cancelling a run now works while the run is still active.

### The data sync on large installs

- Storing the findings per CI, the finding lifecycle, the CI totals and columns, and the day's totals per department and
  service now work in bounded key ranges, each with its own commit. No single database command grows with the size of
  the collection any more; each range is measured and written to the log. A data sync that stops part-way is finished by
  the next one, with the same result.
- A brief Azure SQL failure (a failover, a busy log, a broken connection) is retried on a new connection for up to about
  nine minutes before the step reports it. Query errors still fail at once.
- While the findings per CI are being replaced, the published pages keep showing the previous complete set.

### Status and reports

- The run reports of the collection jobs (identities, Azure, devices, public IPs, privilege tiers) reach Invardia again,
  and every run report lists the steps that succeeded, so a resolved problem closes by itself.
- The status report names a step that runs far past its usual time with no sign of progress.
- The asset pages' copy no longer raises "data behind" while it is being refreshed after a publish.

### Findings and the web app

- The parts of the Risk Score are columns in the Detailed and Summary findings, shown by default: the base and the points
  of each side, the factors with their points, and the weight. They can be sorted and filtered. Earlier collections are
  filled by the data sync, newest first.
- The findings grids use the same filter panel as the CI list: labelled filters, what you are looking at, sort and order.
- Shift+click selects every row between two rows; Ctrl+click selects one more.
- Operations > Jobs shows a job run started outside the pipeline, and what a running step is doing now, with its progress
  where the step counts it.
- Get Started, the mail step: the steps are in the right order and say what is needed.

### Install

- The install takes the common answers as parameters. The quickest install is one line:
  `./setup/Install-SecurityInsight.ps1 -TenantId '<tenant id>' -SubscriptionId '<subscription id>'`. The install page and the
  README show five samples.

### Checks and mails

- The check "far fewer assets from one source" no longer sends a mail; it shows on Operations only.
- A ServiceNow import that does not accept some CIs is raised on the Guards page again, and clears when a complete batch
  is accepted.

## v3.0.8 — the status report after 3.0.5

### Status report

- Since 3.0.5, an install stopped sending its status report to Invardia: the step that reads a job
  start's own values left part of its setup behind for the job that ran next. That step now cleans up after itself,
  and the status report and run reports go out as before. Nothing else changes.

## v3.0.6 — findings filters as dropdowns

### Findings

- **Category, Subcategory and Department are dropdown filters** on the findings of both the Summary and the Detailed
  results, like Domain and Report: tick one or more values, with the number of findings for each. A collection loaded
  before this update shows them as dropdowns after its next data sync.
- The value menus of every filter are easier to read: each value sits next to its tick box.

## v3.0.5 — job starts without a template

### Azure Container Apps

- Azure Container Apps changes what starting a job with its own container settings requires. SecurityInsight no
  longer sends container settings when it starts a job: every start from the web app (Run now on a pipeline, a stage
  or a step, a template release, the mail-only run after a request, the ServiceNow check) is a plain start. The values
  that start needs, such as what to run and who asked, are written to the SecurityInsight database first, and the
  execution reads them when it begins. A start that fails is closed and never runs later. Starting a job keeps
  needing only the right to start it.

## v3.0.1 — more of SecurityInsight in the Community edition, and signed updates

The first public release of SecurityInsight 3. It is installed beside 2.2 - see "Coming from 2.2.x" under v3.0.0 below.

### More in the Community edition

- **Cross-engine correlation** (one object id across all engines) and **full asset properties** are now part of the
  Community edition. The v3.0.0 table below lists them as Pro; from 3.0.1 they are in both editions.
- **Asset tagging**, **verification** and **data health** are in both editions.
- The Community edition shows its own logo in the web app.

### Updates

- A Community install updates from the SecurityInsight update channel. Before anything is installed, the release is
  checked against a signed entry: its version, its size and its SHA-256.
- An update never overlaps another update that is still running, and a running update keeps reporting its stage, so it never looks hung.
- Version numbers are short: 3.0.1, 3.0.2, ...

### Reliability

- When a part of the data sync fails (for example because the database is full), the run reports that part as failed instead of finishing as if all was well.
## v3.0.0 — two editions, one-command updates, and your settings finally win

SecurityInsight 3.0 is the first release with two editions, a new licence for the public edition, and a
signed update path. It also fixes a long-standing
configuration bug that silently ignored some of the settings you set. **Coming from 2.2? There is no upgrade:**
SecurityInsight 3 is installed beside 2.2 - see "Coming from 2.2.x" below.

### Two editions

| | **Community** (this repository) | **Pro** (licensed) |
|---|---|---|
| Asset profiling, Risk Analysis, Risk Score, reports, executive summary | ✅ | ✅ |
| Trend, CMDB enrichment from a CSV, AI classification, Shodan, asset tagging | ✅ | ✅ |
| Cross-engine correlation (one object id across all engines) and asset properties | — | ✅ |
| ServiceNow CMDB connector | — | ✅ |
| Vulnerability close-loop to ServiceNow or a SQL database | — | ✅ |
| Updates | this repository | managed, ring-based rollout |

The Community edition is complete on its own and never contacts a licence server. Without a licence, a
Pro component prints one line saying so and publishes nothing; everything free runs as before.
Pro is available from Invardia -- [pricing](https://invardia.com/pricing/), [buy](https://invardia.com/order/), [60-day Pro trial](https://invardia.com/trial/); licensed customers get support at
[support@invardia.com](mailto:support@invardia.com) or [portal.invardia.com](https://portal.invardia.com/) › Support. Contact: [info@invardia.com](mailto:info@invardia.com).
Invardia – a brand of 2LINKIT, founded and owned by Morten Knudsen.

**Licence:** from 3.0.0 the Community edition is licensed under the **PolyForm Shield License 1.0.0** — you
may use, modify and run it, including commercially inside your own organisation, but not to provide a
product that competes with it. Every version published before 3.0.0 remains under the MIT License.

### Status reports (telemetry) — on by default, one setting turns them off

From 3.0, each install sends Invardia one status report a day (product, edition, version, hosting type, the *kind*
of sign-in identity, licence state) and one short report per engine run (which engine, ok / warning / failed, how
long it took, the stage that failed and the *kind* of error, e.g. `graph-403` or `throttled`). The **Community**
edition reports **anonymously**: a random install id kept on the machine — no tenant id, no host name, no company,
no error text, and counts only as ranges (`1k-10k`). **Pro** reports are identified by the install's key, so failed
or silent runs can be spotted before you call; their error text is shortened and cleaned before it leaves. A report
that cannot be sent never fails or slows a run. **To opt out**, set `$global:SI_Telemetry_Enabled = $false` in
`config\SecurityInsight.custom.ps1` (or the environment variable `SI_TELEMETRY_ENABLED=false`) — nothing is sent at
all then.

### SecurityInsight Pro: licence and updates from Invardia by themselves — on by default, each one setting turns it off

A **Pro** install now does two things with Invardia by itself, every night, through its updater job. The
**Community** edition is not affected: it never asks for a licence and keeps updating from this repository.

- **Automatic licence request.** When the install has no licence, the licence ends within 30 days, or it is in its
  grace period, the updater job asks Invardia for one, checks the licence it receives and installs it. The result —
  installed, or why not — is recorded in the audit trail and mailed to you (the same recipients as the safety-check
  mails). While the licence is valid nothing is asked and nothing is sent. **To turn it off**, set *Automatic
  licence request* (`SI_LicenseRequest_Auto`) to off on the web app's Settings page (or `SI_LICENSE_REQUEST_AUTO=false`
  on the updater job); renew the licence by hand then.
- **Pro updates from Invardia.** The updater job checks Invardia for the release approved for your install's update
  ring, verifies its signature and contents, and applies it — restoring the previous version if anything fails. A
  release that needs a manual step first is held and shown on the Settings page. **To turn it off**, set *Pro updates
  from Invardia* (`SI_InvardiaUpdate_Enabled`) to off (or `SI_INVARDIA_UPDATE_ENABLED=false` on the updater job); the
  install then stays on its current version.

Both are on by default — there is nothing to opt in to. The first run
after the update explains both once, with these switches; the Settings page says when either is off.

### What is new

- **The Detailed report is now the default; the Summary report is optional.** Every summary view (per recommendation
  with its affected assets, per asset, per tier, per domain, category and subcategory, per risk rating, per department)
  is now built from the detailed findings, in both editions, and the Summary step of the daily pipeline is switched off
  unless you changed your pipeline yourself (you can switch it on again under Operations > Jobs). **Installs that showed
  the Summary risk score now show the Detailed score -- it counts findings, not distinct assets -- so the number changes
  once.** The daily trend, the management summary and the mail's management summary follow the Detailed report, and the
  Summary mail recipients receive the Detailed report's mail instead.
- **Every Risk Analysis report has the same structure, and its output names are pinned.** Each report now ends in a
  generated block that lists its output columns and the SecurityInsight fields they fill; a column name is never renamed
  or removed (integrations keep working). The two Defender for Cloud recommendation reports are now split into slices on
  large tenants like every other report. This changes the internal fingerprint of every report once; SecurityInsight
  recognises it as the same report, so **no finding is closed, reopened or marked as fixed because of this update**, and
  first-detected dates and history stay as they were (also in ServiceNow and the SQL hand-off).
- **A finding never closes because a data source went silent.** Each Risk Analysis run now counts the Defender and
  Sentinel tables its reports read (one light count per source, before the reports run). When a table that had rows
  returns none, every report that reads it -- also only to look something up -- is marked *not complete*: it keeps its
  last complete result and none of its findings is closed or marked as fixed. The run says so every time, with the table,
  its last count and date, and the reports held, until the table has rows again. A table that was always empty (a feature
  you do not use) changes nothing, and a report that drops to zero while its source still has rows closes as usual.
  **If you retired that feature on purpose**, an Admin can switch the affected reports off (Reports > the report >
  *Report it*). If the count itself cannot be made, a report is held only when its own source count went from rows to none.
- **A report held at its last result no longer stops the run from being shown.** When SecurityInsight keeps a report at its
  last complete result on purpose -- a data source it reads went silent, or the Entra role read was not complete -- the run
  is still published: every other report shows the new result, the held report shows its last complete result, marked
  *not complete* with the reason, and none of its findings is closed. The run log says so by name ("published, 2 report(s)
  held at their last complete result: ..."). A report that really failed still keeps the whole run from being shown, as
  before, and the message now names that report.
- **SecurityInsight Pro: an update brings its database changes with it, before anything else.** The updater job now
  applies the new version's database tables and columns (additive only: nothing is ever removed or rewritten) and the
  database rights the web app needs, and only then rolls the new version. If the database step cannot be done, the
  update stops before changing anything, your installation keeps running the version it ran, and the reason is shown
  in Operations > Guards and mailed to you. **What an existing Pro install needs, once:** give the updater's identity
  the database rights the updater needs on the SecurityInsight Pro database (see the setup guide). Until then, updates
  wait and say why.

- **The updater job updates itself too.** After the engine jobs, the web app and its MCP server are on the new version
  and healthy, the updater moves its own job to the updater of the same version, as the very last step. The run that
  does it finishes as it started; the next run starts on the new updater. If that last step cannot be done, your
  installation is still updated and the update counts as successful: the updater keeps its current version, the update
  status says why, and the next run tries again. To keep the updater on its current version, set
  `SI_UPDATER_SELF_UPDATE=0` on the updater job.

- **Building the container images works from a deep folder on Windows.** An installation in a long folder path could
  not build its images (the build tool cannot read file paths over 260 characters on Windows). The build now runs from
  a short temporary copy when the path is too long, and the images are the same.

- **SecurityInsight Pro: the ServiceNow hand-off carries the data sensitivity.** The CI import view
  (`snowstage.vImportCi`, in the Pro database and in a SQL CMDB hand-off database) and the Import Set push have a new
  last column, `u_data_sensitivity`: the value SecurityInsight weighs risk with, where your own asset-profile rule's
  override wins over the CMDB record. Every existing column is unchanged and in its place, so your data source and
  transform map keep working; map the new column in your transform map if you want it in the CMDB (the connector page
  and the design guide describe how), or leave it unmapped. The Pro database gets the column with the update's
  database step (or by re-running `setup\Initialize-SIDataSql.ps1`); until then everything else is handed over as before.

- **SecurityInsight Pro: each Risk Analysis report now shows its own figures by default.** Summary counts distinct assets, Detailed counts individual findings, and the web app's Summary / Detailed switch shows each report's own risk score, table and Top-50. To keep both mails on the same figures as before, set *Summary and Detailed agreement* (`SI_AISummary_Mode`) to `Consistent` on the Settings page. The Community edition is unchanged (`Consistent` stays its default), and a value you have already set wins in both editions.

- **The daily jobs run as one pipeline of three stages: Collect, Correlate, Deliver.** Collect gathers the data and
  runs Risk Analysis, Correlate links the same asset seen by several sources, and Deliver hands the results on (the SQL
  data, ServiceNow, the vulnerability connectors, the mails). Each stage starts when the one before it has finished
  and succeeded, so nothing is delivered from a collection that did not complete; inside Deliver a failed
  vulnerability connector no longer stops the data sync or the mails. The pipeline starts at **22:00 in your own time
  zone** (summer time included) and the time and time zone can be changed. **Run now** works on the whole pipeline,
  on one stage or on one step, and nothing ever runs over anything else: a run that finds another one going waits in
  a queue (shown on Operations > Jobs, where it can be cancelled) and starts right after. An existing job flow is taken
  over automatically and keeps its start time. The risk trend is no longer a separate daily job: Risk Analysis writes
  the day's trend row itself.

- **You can always see which version and build you run.** The version and build are shown in the web app footer and every log: the web app shows `v3.0.0` for a release and `v3.0.0-rc.12` for a pre-release build, and every job, launcher and the installer print the version with its build at the start.

- **Defender for Cloud recommendations and vulnerabilities (CVEs)** are collected by the azure engine
  directly — including those the Exposure Graph does not carry — into their own table, and feed two new
  Risk Analysis reports. On by default; `$global:SI_CollectDefenderRecommendations = $false` opts out.
  Defender writes its remediation steps as HTML; SecurityInsight stores them as readable text, links kept.
  A finding on a VM is scored by what the machine is: a vulnerability on a domain controller is tier 0 even
  when the VM carries no criticality tag, and a subscription-wide finding takes the subscription's most critical
  resource.
  Every Azure recommendation now carries a tier, also on a VM the Exposure Graph names by its full DNS name.
  A Defender for Cloud recommendation on a virtual machine is listed once. It was listed twice -- once
  under the machine name and once under the Azure VM name -- so a server appeared twice in the top 50.
- In a tenant with several data collection endpoints of the same name, every engine now posts through the
  endpoint its rule is bound to and creates new rules on your configured endpoint, and run-health records are saved.
- **Trend** in the Community edition: a small daily rollup of your Risk Analysis results, kept for years. The Risk
  Analysis **Summary** run writes the day's trend row itself, from the rows it has just published, so there is nothing
  to schedule. A partial run is not a trend point: that day is a gap, never a drop.
- **Asset tagging is report only by default.** It is the one engine that *can* write (Defender machine tags, Azure
  resource tags, Entra custom security attributes). A run now logs every tag the rules would set and changes nothing;
  it writes only when you ask: `-Apply` on a run, or `$global:SI_AssetTagging_Apply = $true` in
  `config\SecurityInsight.custom.ps1`. `-WhatIfMode` still works (it means report only, and wins over `-Apply`), and
  `WhatIfMode = $true` in your configuration still means report only. Writing also needs the write grants
  (`setup\Grant-SIIdentity.ps1 -Tagging`, or the Tag Contributor role setup grants only when you tick "Also allow
  asset tagging").
  This holds for **every way the tagging is started**: every launcher, and the engine started directly
  (`engine\asset-tagging\AssetTagging.ps1`, which now takes `-Apply` and `-WhatIfMode` too).
- **Managed identity is the default sign-in.** The container jobs, the web app and the updater sign in with their own
  managed identities.
- **Updates come through a signed, staged release channel.** The updater takes only the release approved for your
  install's **update ring** (ring 3, broad, by default; ring 2, early release, by choice), checks its signature against
  the update key the installed version ships with, refuses an older or replayed release, and checks that the download
  is exactly the signed one (size and SHA-256). It then builds the new images in your registry and moves your jobs to
  them, restoring the previous version if anything fails. A release that needs a manual step first, or a newer
  starting version, is **held** and says why.

### Container hosting

- **Every non-secret setting in your config now reaches the container jobs.** A container never reads your
  config file; until now each setting needed its own mapping and most had none. Secrets still travel only as
  job secrets.
- **Azure OpenAI and a storage account key are no longer required.** Without a key, the jobs use their own
  identity (OAuth); without OpenAI, they run without AI classification.
- **The Shodan key reaches the public-IP job.** It did not before, so public IPs were collected without
  Shodan enrichment while the run reported success.
- **Trend:** the trend job is created next to the other jobs (09:00 UTC by default). When your jobs run as one
  pipeline it has no timer of its own — Risk Analysis writes the day's trend row — and it stays runnable by hand.
- **Setup now remembers where your containers live**, so every later update finds them.

### Fixes

- **Your own asset-profile rule now wins over the CMDB record.** When a rule maps assets to a CMDB service and also
  sets `cmdbName`, `cmdbCriticality` or `cmdbDataSensitivity`, the rule's value is used for those assets instead of the
  CMDB record's, field by field — before, only the service id was taken from the rule. The profile tables record
  where each value came from (`CmdbNameSource`, `CmdbCriticalitySource`, `CmdbDataSensitivitySource`), the weighted
  risk score follows the effective values, and SecurityInsight Pro's CI table and ServiceNow hand-off carry them too.
- **Settings in `config\SecurityInsight.custom.ps1` now override the shipped per-engine defaults** — as
  the samples and documentation always said. Before, the shipped defaults loaded *after* your file and
  silently replaced about 60 settings, among them the export destination, the bucket cap, the output
  sinks, forced full runs and the Defender workspace.
- A tier cadence written as a bare number (`$global:SI_TierCadence_T3 = 336`) now means hours. It used to
  fall back to one day, so low-tier assets were re-classified daily.
- The Risk Analysis launchers honour the report-template settings the configuration reference documents.
- Risk Analysis correctness: a hunting query that times out now fails loudly instead of returning a partial
  result; findings lost in adaptive bucketing are accounted for; the report's row count is checked against
  what was ingested; mail sender, number and date formatting (also on non-English hosts), the AI summary
  timeout, the Top-50 ordering and the weight columns were corrected.
- Asset profiling: dates on PowerShell 7 and non-English hosts, enrichment keys, silent under-collection,
  storage access, the Shodan monthly cap and its cache, Log Analytics type handling and Resource Graph paging
  were corrected.
- Trend: the "Tier-0 assets with findings" figure — and every other asset count in the trend (per severity, tier
  and domain) — now counts assets. It used to count the kinds of finding, so one machine with three problems
  showed as three and a vulnerability on twenty machines showed as one. Trend points recorded before this
  update keep the old figure.
- Trend: the weekly opened and closed figures now count every affected asset — a vulnerability on three
  machines counts three — so from this update they rise compared with earlier weeks.
- **Azure recommendations no longer go missing when the Exposure Graph loses a recommendation's own entry.** The
  graph can keep the link from a recommendation to a resource after the recommendation itself has left it; such a
  recommendation (for example "Public network access on Azure SQL Database should be disabled", or "Audit flow logs
  configuration for every virtual network") was dropped from the Azure recommendations reports although Defender for
  Cloud still lists it as unhealthy. It is now reported from the link itself, with Defender for Cloud's severity. The
  hand-off to the Defender for Cloud recommendations report also matches on Defender's own assessment, so a
  recommendation the two sources name differently is listed once. Expect these reports to grow on their next run.
  SecurityInsight Pro: the change ships as template pack 1.3 (Template releases).
- **The CVE reports see every vulnerability Defender lists.** `Device_Missing_CVEs_*` read only the vulnerabilities
  the Exposure Graph links to a device — about two in three. They now also read Defender Vulnerability Management
  directly, so a device with vulnerabilities but no graph link is no longer missing. Expect these reports to grow.
- **A split Summary report keeps every asset.** A large Summary report that is divided into parts kept the assets of
  one part only, so the devices with the most findings could be missing from it. Expect more Summary rows.
- **One machine has one tier everywhere.** A machine seen by several sources (Entra, Defender, the Exposure Graph,
  Azure) is one asset with one tier and one name in every report; before, each source could give it its own tier.
- Endpoint profiling: devices that share one name in Defender — for example devices Defender lists without a real
  computer name — are now each profiled under their own Defender device id. Before, they were merged into one asset
  and which device it described changed from run to run, so its findings appeared as "new" on one run and "no longer
  reported" on the next while the other devices were not profiled at all. The endpoint asset count can rise by the
  number of such devices. Devices with a unique name are merged across sources exactly as before.

### Coming from 2.2.x

There is no upgrade from 2.2 to 3.0. SecurityInsight 3 is a separate installation: it runs in Azure Container Apps
with its own SQL database and web app, signs in with managed identities and keeps its settings in the database. Install
it beside 2.2 with the guided install, in its own resource group (default `rg-si`), run both while you compare the
results, and switch 2.2 off when you are ready. 3.0 does
not read or change anything of a 2.2 installation, and a 2.2 installation is never updated to 3.0.

Every step - what you need, the install, running both, what you carry over by hand and what to remove when you retire
2.2 - is in [SecurityInsight 3 beside 2.2](https://invardia.com/docs/securityinsight/side-by-side/).

---

SecurityInsight 3 replaces SecurityInsight 2.2; the 2.2 release history is not part of these notes.
