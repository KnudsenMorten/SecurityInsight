# Naming

SecurityInsight follows one naming convention, shared by every Invardia product: **a short code in Azure, the full name
where people read.** The product code is `si`. Names never carry the environment or the update ring; the resource group
and its tags say which environment an install is.

## Azure resources and identities

| Kind | Pattern | SecurityInsight |
|---|---|---|
| Container app | `ca-<code>-<purpose>` | The web app and the MCP server |
| Container Apps job | `caj-<code>-<purpose>` | One job for each pipeline step, the updater, its 15-minute check, and the job that starts what the web app asks for |
| Managed identity | `id-<code>-<role>` | One identity for each role: the engine, the web app, the MCP server, the updater, asset tagging |
| Entra group | `grp-<code>-<purpose>` | The SQL admin group |

The purpose words are the same in every product: `engine`, `web`, `updater`, `mcp`. The web app is the one exception:
it keeps its name at every install, so its address stays the one your people know. Every name is in the table at the
end of this page.

## Where people read

| What | Name |
|---|---|
| The web app's sign-in application (app registration and enterprise application) | **SecurityInsight** |
| SecurityInsight's engine application, where the install has one | **SecurityInsight Engine** |
| The SQL admin group's display name | **grp-si-sql-admins** (a group's name is its standard name) |
| The mail sender's display name | **SecurityInsight** |
| The product in every page, mail subject and report | **SecurityInsight** |
| The Support app | **Invardia Support** |

## Existing installs

Azure cannot rename a container app, a job, a managed identity, a SQL server, a Key Vault or a registry. So:

- **Container apps, jobs and the other resources keep their names.** The update moves each managed identity to its
  standard name, one install at a time: it creates the new identity, gives it the same rights, switches over, and removes
  the earlier identity only once the new one is proven.
- **Display names are renamed by the update** on every install: the engine application first, then the sign-in
  application - only from SecurityInsight's earlier name; a name you chose is kept. Each is renamed once, read back, and
  put back if it does not take. **The SQL admin group keeps its standard name grp-si-sql-admins:** where an earlier update
  renamed it to *SecurityInsight SQL admins*, the update renames it back if it may change the group; usually it may not, and
  then Invardia support does it. The group, its members and its rights stay the same, and a name you chose yourself is left
  as it is. A Community installation's own group likewise gets its standard name grp-si-community-sql-admins back. Where the
  update may not rename an object, it says so in one line, and an administrator can also do it with
  `Set-SIDisplayNames.ps1`. The mail sender's display name has always been *SecurityInsight*.
- **Never renamed:** the mail sender's address and the Exchange scope that limits sending to it, because your own mail
  rules may refer to them.
- **An install is never half-renamed.** When an install's resource group already holds any component under the earlier
  names, every component keeps the earlier names, also when setup is run again.

SecurityInsight never finds its own resources by a name written into its code. Every install records the names it runs
with, and every part of SecurityInsight reads them from that record, so earlier and new names work side by side.

<!-- naming-table -->
| Role | Standard name | Earlier name | Identity |
|---|---|---|---|
| The pipeline and its steps (the engine jobs) | `caj-si-flow`, `caj-si-<step>` for each step | - | `id-si-engine` (earlier: `id-si-<ring>-<edition>-<hosting>`) |
| The updater job | `caj-si-updater` | - | `id-si-updater` (earlier: `uami-si-updater`) |
| The updater's 15-minute check for security updates | `caj-si-image-check` | - | The updater's identity |
| The job that starts what the web app asks for | `caj-si-job-requests` | - | The engine's identity |
| The database job | `caj-si-dbinit` | - | `id-si-dbinit` |
| The asset tagging job | `caj-si-asset-tagging` | - | `id-si-tagging` (earlier: `uami-securityinsight-tagging`) |
| The web app | `ca-si-management` | - (unchanged: the web app keeps its name and address at every install) | `id-si-web` (earlier: `uami-si-management`) |
| The MCP server | `ca-si-mcp` | - | `id-si-mcp` (earlier: `uami-si-mcp`) |
| The SQL admin group | `grp-si-sql-admins` | - | - |
| The sign-in application | *SecurityInsight* | *SecurityInsight Management* (until the update renames it) | - |
| The engine application, where the install has one | *SecurityInsight Engine* | *SecurityInsight* (until the update renames it) | - |
<!-- /naming-table -->
