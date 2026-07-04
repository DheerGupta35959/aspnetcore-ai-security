using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.ValueObjects;

public sealed record PromptValidationResult(
    bool IsValid,
    double RiskScore,
    RiskLevel RiskLevel,
    ThreatCategory ThreatCategory,
    RecommendedAction RecommendedAction,
    string DetectionReason,
    string? DetectionEvidence = null,
    double ConfidenceScore = 0,
    IReadOnlyList<string>? MatchedPatterns = null,
    Dictionary<string, object>? Metadata = null)
{
    public static PromptValidationResult Allowed() =>
        new(true, 0, RiskLevel.None, ThreatCategory.None, RecommendedAction.Allow, "No threats detected");

    public static PromptValidationResult Blocked(string reason, ThreatCategory category, double riskScore = 0.9) =>
        new(false, riskScore, RiskLevel.Critical, category, RecommendedAction.Block, reason);
}
