using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class SecurityIncident
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Title { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public ThreatCategory ThreatCategory { get; set; }
    public RiskLevel Severity { get; set; }
    public string UserId { get; set; } = string.Empty;
    public string? IpAddress { get; set; }
    public string CorrelationId { get; set; } = string.Empty;
    public string? Evidence { get; set; }
    public string? AffectedResource { get; set; }
    public bool IsAcknowledged { get; set; }
    public string? AcknowledgedBy { get; set; }
    public DateTime? AcknowledgedAt { get; set; }
    public bool IsResolved { get; set; }
    public string? ResolvedBy { get; set; }
    public DateTime? ResolvedAt { get; set; }
    public string? ResolutionActions { get; set; }
    public DateTime DetectedAt { get; set; } = DateTime.UtcNow;
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}
