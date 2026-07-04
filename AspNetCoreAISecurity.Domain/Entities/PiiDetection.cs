using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class PiiDetection
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public PiiCategory Category { get; set; }
    public string DetectedValue { get; set; } = string.Empty;
    public string? MaskedValue { get; set; }
    public string Context { get; set; } = string.Empty;
    public double ConfidenceScore { get; set; }
    public string DetectionPattern { get; set; } = string.Empty;
    public RecommendedAction Action { get; set; }
    public string Source { get; set; } = string.Empty;
    public string CorrelationId { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
}
