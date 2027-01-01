namespace SI.Management.Web.Audit;

/// DATA-SI3-040: THE ALLOW-LIST of the audit trail. A request field's value is recorded in clear ONLY when its name is
/// here (or starts with one of <see cref="ClearPrefixes"/>, or names a non-secret setting) and does not look like a
/// secret (<see cref="IsSecretField"/>, the second guard). Every other value is recorded as "(hidden, N chars)" -- the
/// field is still listed by name, so the row says which fields a change touched.
/// The list holds the app's own form fields (every static name= / asp-for= of the pages, minus content blobs and
/// secret-looking names), the target / scope fields and the export filter keys. A NEW form field is hidden until it is
/// added here on purpose -- AuditClearFieldsTests fails until each static field of every page is either on this list or
/// on <see cref="HiddenFields"/>.
public static partial class AuditRedaction
{
    /// Form fields kept hidden on purpose: content and configuration bodies (a document, a rule's YAML, a KQL query, an
    /// import file) -- the change itself is in the change journal, not in the audit row.
    public static readonly IReadOnlySet<string> HiddenFields = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "Body", "Yaml", "Query", "MappingJson", "SettingsJson", "TranscriptJson", "Template", "Templates", "KeyBlocks",
        "MembersFile", "ServicesFile", "Upload", "#a-owner", "#e-owner",
    };

    /// Dynamic field families whose values are view state, filters or a setting's metadata (never a value someone typed
    /// as a secret): finding actions (a.), grid filters (f., pfv.), per-table view state (t.), a settings card's
    /// reset / version / scope / parity confirmation, a connector step's read version.
    public static readonly IReadOnlyList<string> ClearPrefixes =
        ["a.", "f.", "pfv.", "t.", "reset:", "ver:", "scope:", "cxver:", SI.Management.Web.Settings.V1Parity.ConfirmField + ":"];

    /// The keys the app's OWN audit documents use (the JSON a handler or a service builds and the trail keeps -- every
    /// such document passes <see cref="Json"/> where the row is written). Read from each writer: the request echo and
    /// the export record (AuditFilter), the finding actions (Apply), backups, commits, guards, resend, verification, the
    /// settings export / import, the licence claim, notifications, presentation, exemption requests, a connector's
    /// definition. A key that is not here, not a request field, not a report / alert id and not a non-secret setting is
    /// HIDDEN -- a new key a handler records shows up as "(hidden, N chars)" until it is added here on purpose.
    public static readonly IReadOnlySet<string> RecordFields = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        // the request echo / an audited export or refusal
        "page", "handler", "filter", "rows", "file", "note", "method", "role",
        // the finding actions
        "action", "source", "collection", "all", "matching", "form", "done", "refused", "refusedIds", "results", "id", "asset", "outcome", "why",
        // backups, commits, the settings export / import
        "backupId", "noChange", "trigger", "pinned", "verdict", "message", "from", "exportedBy", "records", "secondPerson", "areas", "area",
        "n", "approve", "kind", "requestedBy", "commit", "staged", "sections", "section", "version", "approvalId", "flagged",
        // guards and releases
        "mode", "until", "release", "endedEarly", "by", "guard", "scope", "held", "planHash", "validFor", "untilUtc", "approvedBy",
        "findings", "heldBecause", "incomplete", "markedPartial", "run", "hours", "acknowledgeAll", "acknowledged", "events", "window", "search",
        // resend, verification
        "request", "connector", "partial", "job", "execution", "opened", "reopened", "closed", "decision", "owner", "reviewDays",
        // the licence claim, notifications, presentation, exemption requests
        "claim", "claimAgain", "recipient", "access", "accessText", "added", "notChecked", "Address", "Audience", "Off", "SeverityFloor",
        "slides", "origin",
        // a connector's definition (its settings / mapping documents and secret references stay hidden)
        "Name", "Kind", "Direction", "Enabled", "Mode", "AllowCreate", "AllowClose",
    };

    /// The report and alert ids the recipient grids are keyed by (Reports, Get Started): the fixed ones and the
    /// management summaries' (<see cref="RecordPrefixes"/>).
    public static readonly IReadOnlySet<string> NotifyIds =
        new HashSet<string>(SI.Management.Web.Notify.NotifyCatalog.Fixed.Select(e => e.Id), StringComparer.OrdinalIgnoreCase);

    /// Key families of the app's own records: an uploaded file of the request echo, a management summary's id.
    public static readonly IReadOnlyList<string> RecordPrefixes = ["file:", SI.Management.Web.Notify.NotifyCatalog.MgmtSummaryPrefix];

    public static readonly IReadOnlySet<string> ClearFields = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        // the fields that name the object or the scope of a request (AuditTargets)
        "id", "name", "key", "job", "principalId", "departmentId", "memberId", "advisorId", "signInId", "ruleId", "overrideId", "flowId",
        "exemptionId", "requestId", "number", "serviceNumber", "domain", "role", "kind", "person", "scope", "pack", "item", "assetKey",
        "findingKey", "ids", "securityDomain", "dom", "department", "dept",
        // the export / view filter keys (AuditExports.QueryText)
        "c", "p", "size", "sort", "dir", "tier", "sev", "rep", "rating", "row", "sel", "cols", "view", "nav", "format", "show", "tab",
        "psort", "pdir", "pv", "edit", "exempted", "tool", "type", "class", "by", "days", "page", "filter", "status", "owner",
        "severity", "category", "engine", "run", "collection", "from", "to", "q", "svc", "unassigned",
        // every static form field of the pages that is neither a body nor secret-looking
        "a", "a.approveNow", "a.approver", "a.assignee", "a.canonical", "a.comment", "a.customDate", "a.departmentId",
        "a.due", "a.entraId", "a.entraKind", "a.entraMail", "a.entraName", "a.format", "a.note", "a.period", "a.reason",
        "a.remind", "a.scope", "a.status", "a.title", "ab", "about", "AcceptId", "AcceptUnverified", "AccountMail", "ack",
        "Act", "action", "Address", "AddTick", "advisorId", "AFrom", "age", "AiNotes", "all", "allAction", "AllowClose",
        "AllowCreate", "AName", "ApprovalId", "Approve", "ApproveNow", "Approver", "asset", "Assets", "AssetTags",
        "Assignee", "ATarget", "Audience", "back", "BackupId", "bases", "BName", "BPlace", "BSend", "BTarget", "by", "c",
        "Cadence", "CancelReason", "card", "cat", "category", "ChangeAction", "Channel", "Check", "ci", "ciIds", "CiKey",
        "CiKinds", "CiReason", "CiTiers", "ClientId", "CollectionId", "cols", "Column", "Columns", "comment", "company",
        "ConfigurationIds", "Connector", "contains", "Critical", "Criticality", "Cron", "CustomDate", "CveMinAgeDays",
        "Cves", "cycle", "D", "DataSensitivity", "Day", "DayOfMonth", "days", "dec", "decision", "Department",
        "departmentId", "desc", "Describe", "description", "Destination", "dim", "dir", "Direction", "displayName", "dom",
        "domain", "Domains", "Draft", "Due", "edit", "Enable", "Enabled", "Engine", "EntraId", "EntraKind", "EntraMail",
        "EntraName", "Environment", "EventId", "EveryHours", "execution", "exempted", "ExemptionId", "ExemptReason",
        "ExemptScope", "ExemptUntil", "expires", "expiry", "F", "factorState", "Fallback", "field", "FindingKey",
        "Fingerprint", "fix", "Floor", "FlowCadence", "flowId", "FlowIntervalHours", "FlowRunId", "FlowStartTime", "FlowTimeZone",
        "FlowWeekday", "ForAll", "Form.Description", "Form.Gate", "Form.Id", "Form.Marker", "Form.Mode",
        "Form.NamePatterns", "Form.Original", "Form.QueryEngine", "Form.Stem", "Format", "ForwardTo", "from",
        "Gates.Contains", "Gates.MatchesRegex", "Gates.Original", "Gates.StartsWith", "Grain", "grid", "group", "groupKey",
        "handler", "Hash", "High", "history", "Hours", "id", "Ids", "impact", "InstanceUrl", "isExternal", "job", "keep",
        "key", "kind", "Kpi", "LayoutId", "LeaveAs", "lifecycle", "LinkId", "LinkPage", "LinkQuery", "LinkTo", "mail",
        "Mailbox", "MailboxExists", "MailboxName", "MailDisplayName", "MailDomainOther", "MailDomainPick",
        "maintenanceWindows", "MakeEmpty", "match", "matchValues", "measure", "Methods", "Mode", "Moderate", "name", "names", "never",
        "NewId", "NewName", "note", "numberFormat", "objectId", "Often", "On", "onlySet", "Op", "OpenedOn", "origin", "OtherField",
        "OtherValues", "Output", "OutputsVersion", "overrideId", "owner", "OwnerMail", "p", "pack", "ParityConfirm", "pattern", "Period",
        "person", "pf", "pick", "PickEntity", "Pinned", "PlanHash", "Presentation", "Principal", "PrincipalId",
        "PrincipalType", "priority", "product", "Publish", "Purpose", "q", "qa", "Question", "ReadVersion", "ReadVersions",
        "reason", "Recipients", "recommendation", "ReleaseId", "Remind", "rep", "Report", "Reports", "RequestId", "Return",
        "ReturnTo", "returnUrl", "ReviewAction", "reviewed", "risk", "Role", "rollback", "rows[].Company", "rows[].Name",
        "rows[].Person", "rows[].Remove", "rule", "ruleId", "RuleKey", "run", "S", "scope", "ScopeDomains", "ScopeKinds",
        "ScopeTiers", "Sections", "sel", "Selected", "set", "sev", "Severities", "Severity", "shared", "show", "shown", "shownkeys", "signInId",
        "size", "SmtpPort", "SmtpServer", "SmtpUser", "SmtpUseSsl", "sort", "sortOrder", "source", "src", "Stage",
        "StageRunIfPreviousFailed", "StartTime", "state", "status", "Step", "StepEnabled", "StepKind", "StepOnFailure", "StepSequence", "StepTimeout",
        "StepWithPrevious", "StrictReason", "subcategory", "SwitchOn", "SwitchOutput", "SwitchOutputs", "SwitchTo", "tab",
        "Table", "target", "TestTo", "text", "Tick", "tier", "Tiers", "Timeline", "TimeUtc", "Title", "to", "top",
        "ToStage", "try", "tz", "unlinked", "UnlinkReason", "UserName", "v", "Valid", "value", "ValueText", "vb", "vendor",
        "vendorMail", "vendorName", "verdict", "Version", "view", "vs", "Weekday", "What", "win",
    };
}
