namespace SI.Management.Core;

public static class EstateQueriesExtensions
{
    /// <summary>
    /// The ranking with every tier 0 asset in it: the most critical tier comes first, so the first
    /// <see cref="QueryParameters.MaxRanked"/> hold them all, unless even the last of them is tier 0. Then the longer list is
    /// read (<see cref="QueryParameters.MaxRankedTier0"/>). Rows of one asset are merged after the read, so a full list can
    /// come back shorter than its maximum: more than half of it counts as full.
    /// </summary>
    public static async Task<QueryResult<IReadOnlyList<TopRisk>>> Tier0RankedAsync(this IEstateQueries queries, CancellationToken ct)
    {
        var first = await queries.RankedAssetsAsync(QueryParameters.MaxRanked, ct).ConfigureAwait(false);
        return first.Data.Count > QueryParameters.MaxRanked / 2 && first.Data[^1].Tier.Trim() == "0"
            ? await queries.RankedAssetsAsync(QueryParameters.MaxRankedTier0, ct).ConfigureAwait(false)
            : first;
    }
}