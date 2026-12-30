# Remove SecurityInsight

This page tells you how to remove SecurityInsight 3 from your environment, step by step, and what stays afterwards. It
is the same for the Community edition and Pro. You need *Owner* on the resource group, and *Global Administrator* or
*Privileged Role Administrator* for the steps in Entra ID.

## Before you start

- Save what you want to keep: export the lists you need from the web app to Excel. When the resource group is deleted,
  the databases are gone too.
- Tell the people who get SecurityInsight's reports and mails.

## Remove it

1. **The Invardia Support app, if you created one.** Run `Grant-SISupportAccess -Remove`. Then remove the app with
   Invardia's script (`-Action Remove`), or delete it in Entra ID. See [Support access](support-access).
2. **The resource group.** Delete SecurityInsight's resource group in the Azure portal. This removes the jobs, the web
   app, the MCP server, the updater, the managed identities, the container registry, the storage account, the database
   server with its databases, the Key Vault, and the Log Analytics workspace when setup created it. Look through the
   group first: a resource of your own in it is deleted too. Azure keeps the deleted Key Vault for its retention days
   (90 by default) and then removes it by itself. Purge protection prevents an earlier removal.
3. **Role assignments outside the resource group.** Remove the roles SecurityInsight's identities had elsewhere: *Reader*
   where it collected, and *Log Analytics Reader* on your Sentinel workspace. After step 2 Azure shows them as
   *Identity not found*.
4. **The sign-in app.** Delete the app registration *SecurityInsight* in Entra ID. The permissions of the managed
   identities are already gone with step 2.
5. **The SQL admin group.** Delete the group in Entra ID. Its name is on the page [Naming](naming).
6. **Mail, if SecurityInsight sent it from a shared mailbox.** Remove the Exchange management scope and its role
   assignment, and the mailbox when it was made for SecurityInsight only.
7. **Tags, if asset tagging wrote them.** They stay on your devices, resources and identities, because they are yours.
   Remove them if you want.

## What stays

- **Log Analytics.** Data in a workspace you already had stays there until the workspace's own retention removes it.
- **Your other systems.** Tickets, CMDB records and files SecurityInsight handed over stay where they are.
- **At Invardia.** Invardia keeps your licence, and the reports your installation sent, for as long as its own retention
  says. It holds nothing of your directory or your findings.

## Move from one edition to the other

You do not have to remove anything to change edition. Pro is switched on by a licence, on the same installation. When
a Pro licence ends, the jobs that need it stop. Your data stays.
