namespace SI.Management.Web.Links;

/// <summary>
/// SECURITY-PACK-1 (framework section 12.10): the security review pack -- the document a customer's security team reads to
/// approve SecurityInsight -- is linked from the product GUI: Help (This version), Settings (Licence) and Get Started.
/// The address is the one the pack itself names (release/product-info/content/docs/security-pack.json "url"); a guard test
/// (SIv3-ScriptDocs) keeps the two the same.
/// </summary>
public static class ProductLinks
{
    /// <summary>The security review pack on invardia.com.</summary>
    public const string SecurityPackUrl = "https://invardia.com/products/securityinsight/security/";

    /// <summary>The link's text, the same on every page.</summary>
    public const string SecurityPackText = "Security review pack (for your security team)";
}
