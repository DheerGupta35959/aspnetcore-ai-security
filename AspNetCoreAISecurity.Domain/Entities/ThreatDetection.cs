using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class ThreatDetection
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid? PromptAuditId { get; set; }
    public ThreatCategory ThreatCategory { get; set; }
    public RiskLevel RiskLevel { get; set; }
    public double RiskScore { get; set; }
    public double ConfidenceScore { get; set; }
    public string DetectionReason { get; set; } = string.Empty;
    public string DetectionEvidence { get; set; } = string.Empty;
    public RecommendedAction RecommendedAction { get; set; }
    public string UserId { get; set; } = string.Empty;
    public string? Model { get; set; }
    public string CorrelationId { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public bool IsResolved { get; set; }
    public string? ResolvedBy { get; set; }
    public DateTime? ResolvedAt { get; set; }
    public string? ResolutionNotes { get; set; }
}
