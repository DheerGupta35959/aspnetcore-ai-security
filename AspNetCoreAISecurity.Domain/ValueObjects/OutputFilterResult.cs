using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.ValueObjects;

public sealed record OutputFilterResult(
    bool IsSafe,
    string OriginalContent,
    string SanitizedContent,
    bool HasPii,
    IReadOnlyList<PiiDetectionResult> PiiDetections,
    RecommendedAction Action,
    int TotalFindings)
{
    public static OutputFilterResult Safe(string content) =>
        new(true, content, content, false, Array.Empty<PiiDetectionResult>(), RecommendedAction.Allow, 0);
}

public sealed record PiiDetectionResult(
    PiiCategory Category,
    string OriginalValue,
    string? MaskedValue,
    int StartPosition,
    int Length,
    double ConfidenceScore,
    RecommendedAction Action);
