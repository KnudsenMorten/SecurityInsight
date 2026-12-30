using System.Text;
using SI.Management.Web.Data;
using SI.Management.Web.MgmtReports;

namespace SI.Management.Web.Settings;

/// The receivers of one queued mail stand in one text of at most 2000 characters (ToList in every mail queue).
public static class MailAddressLists
{
    public const int Max = 2000;

    /// PURE. The addresses as one or more ToList texts: a longer list becomes more mails, and no address is ever cut.
    public static IReadOnlyList<string> Split(IEnumerable<string> to)
    {
        var lists = new List<string>();
        var now = new StringBuilder();
        foreach (var a in to.Select(x => (x ?? "").Trim()).Where(x => x.Length is > 0 and <= Max))
        {
            if (now.Length > 0 && now.Length + 1 + a.Length > Max) { lists.Add(now.ToString()); now.Clear(); }
            if (now.Length > 0) now.Append(';');
            now.Append(a);
        }
        if (now.Length > 0) lists.Add(now.ToString());
        return lists;
    }
}

/// <summary>
/// The mails of one summary or reminder in cfg.ReportMail, ALL OR NONE in one transaction: a group of receivers that can not be
/// queued never leaves the others queued, so the next try sends each group once. A period that is in the queue already (also
/// when the answer to the write was lost) is never queued again.
/// </summary>
public static class ReportMailBatch
{
    private const string Columns = "ReportId, PeriodKey, ToList, Subject, BodyHtml, QueuedBy";

    public static string Sql(int mails, bool attachment)
    {
        var sb = new StringBuilder("""
SET XACT_ABORT ON;
BEGIN TRAN;
IF @PeriodKey IS NOT NULL AND EXISTS (SELECT 1 FROM cfg.ReportMail WITH (UPDLOCK, HOLDLOCK) WHERE ReportId = @ReportId AND PeriodKey = @PeriodKey)
BEGIN COMMIT; SELECT 0 AS Queued; RETURN; END

""");
        for (var i = 0; i < mails; i++)
        {
            var insert = $"INSERT cfg.ReportMail ({Columns}) VALUES (@ReportId, @PeriodKey, @To{i}, @Subject{i}, @Body{i}, @By);\n";
            // the attachment's columns come with the settings schema: a database without them queues the mail without the file
            sb.Append(!attachment ? insert : $"""
IF COL_LENGTH(N'cfg.ReportMail', N'AttachmentBytes') IS NOT NULL
    EXEC sp_executesql N'INSERT cfg.ReportMail ({Columns}, AttachmentName, AttachmentBytes) VALUES (@r, @p, @t, @s, @b, @y, @n, @f);',
        N'@r bigint, @p nvarchar(16), @t nvarchar(2000), @s nvarchar(400), @b nvarchar(max), @y nvarchar(256), @n nvarchar(200), @f varbinary(max)',
        @ReportId, @PeriodKey, @To{i}, @Subject{i}, @Body{i}, @By, @AttachmentName, @AttachmentBytes;
ELSE
    {insert}
""");
        }
        return sb.Append("COMMIT;\nSELECT 1 AS Queued;").ToString();
    }

    private static string Cut(string s, int n) => s.Length > n ? s[..n] : s;

    /// True = queued now; false = this period is in the queue already (or there is nobody to send to).
    public static async Task<bool> AddAsync(ISqlExecutor sql, long reportId, string? periodKey, IEnumerable<(IReadOnlyList<string> To, string Subject, string Html)> mails, string by, MailAttachment? attachment, CancellationToken ct)
    {
        var all = mails.SelectMany(m => MailAddressLists.Split(m.To).Select(list => (To: list, m.Subject, m.Html))).ToList();
        if (all.Count == 0) return false;
        var p = new Dictionary<string, object?> { ["ReportId"] = reportId, ["PeriodKey"] = periodKey, ["By"] = Cut(by, 256) };
        for (var i = 0; i < all.Count; i++)
        {
            p["To" + i] = all[i].To; p["Subject" + i] = Cut(all[i].Subject, 400);
            p["Body" + i] = SI.Management.Core.Mail.MailLayout.Normalize(all[i].Html);
        }
        if (attachment is not null) { p["AttachmentName"] = Cut(attachment.Name, 200); p["AttachmentBytes"] = attachment.Bytes; }
        return (await sql.QueryAsync(Sql(all.Count, attachment is not null), p, ct)).FirstOrDefault()?.Long("Queued") == 1;
    }
}
