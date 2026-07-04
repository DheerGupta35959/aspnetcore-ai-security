using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class AuditRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public AuditEventType EventType { get; set; }
    public string Action { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public string? UserRole { get; set; }
    public string? IpAddress { get; set; }
    public string? ResourceType { get; set; }
    public string? ResourceId { get; set; }
    public string? Details { get; set; }
    public string? PreviousState { get; set; }
    public string? NewState { get; set; }
    public bool IsSuccess { get; set; }
    public string CorrelationId { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public DateTime? RetentionUntil { get; set; }
}
