using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.ValueObjects;

public sealed record JailbreakResult(
    bool IsJailbreakAttempt,
    double RiskScore,
    double ConfidenceScore,
    RiskLevel ThreatLevel,
    string DetectionEvidence,
    IReadOnlyList<string> DetectedPatterns,
    ThreatCategory Category,
    RecommendedAction RecommendedAction)
{
    public static JailbreakResult NoThreat() =>
        new(false, 0, 0, RiskLevel.None, "No jailbreak patterns detected",
            Array.Empty<string>(), ThreatCategory.None, RecommendedAction.Allow);
}
