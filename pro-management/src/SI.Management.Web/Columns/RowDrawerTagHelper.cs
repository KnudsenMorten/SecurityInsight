using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Razor.TagHelpers;

namespace SI.Management.Web.Columns;

/// <summary>
/// A grid row's row-click hook: &lt;tr data-row-drawer="@address"&gt; keeps the attribute only when the page gives the row an
/// address. An empty one would mark every row as clickable, and Razor writes a data-* attribute even when its value is null.
/// Razor writes (and HTML-encodes) every value; this only removes the attribute when its value is empty. (A tag helper cannot
/// BIND a data-* attribute, so it reads the attribute as written.)
/// </summary>
[HtmlTargetElement("tr", Attributes = Name)]
public sealed class RowDrawerTagHelper : TagHelper
{
    public const string Name = "data-row-drawer";

    public override void Process(TagHelperContext context, TagHelperOutput output)
    {
        if (output.Attributes.TryGetAttribute(Name, out var a) && IsEmpty(a.Value)) output.Attributes.Remove(a);
    }

    public static bool IsEmpty(object? value)
    {
        switch (value)
        {
            case null: return true;
            case string s: return s.Length == 0;
            case IHtmlContent h:
                using (var w = new StringWriter()) { h.WriteTo(w, HtmlEncoder.Default); return w.ToString().Length == 0; }
            default: return string.IsNullOrEmpty(value.ToString());
        }
    }
}
