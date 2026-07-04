using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.ValueObjects;

public sealed record RagValidationResult(
    bool IsSafe,
    double RiskScore,
    RiskLevel RiskLevel,
    string DocumentId,
    DocumentTrustLevel DocumentTrustLevel,
    IReadOnlyList<string> DetectedThreats,
    string? SanitizedContent = null,
    string? Reason = null)
{
    public static RagValidationResult Safe(string documentId, DocumentTrustLevel trustLevel) =>
        new(true, 0, RiskLevel.None, documentId, trustLevel, Array.Empty<string>());
}
