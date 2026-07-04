namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class RateLimitViolation
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string UserId { get; set; } = string.Empty;
    public string? ApiKey { get; set; }
    public string? Model { get; set; }
    public string? ToolName { get; set; }
    public string? SessionId { get; set; }
    public string LimitType { get; set; } = string.Empty;
    public long CurrentCount { get; set; }
    public long MaxAllowed { get; set; }
    public string ViolationReason { get; set; } = string.Empty;
    public string CorrelationId { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public TimeSpan? RetryAfter { get; set; }
    public bool IsThrottled { get; set; }
}
