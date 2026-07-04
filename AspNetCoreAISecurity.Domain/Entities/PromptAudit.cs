namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class PromptAudit
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string PromptHash { get; set; } = string.Empty;
    public string? PromptVersion { get; set; }
    public string UserId { get; set; } = string.Empty;
    public string? Model { get; set; }
    public string? ToolInvoked { get; set; }
    public string AuthorizationResult { get; set; } = string.Empty;
    public int PromptTokens { get; set; }
    public int CompletionTokens { get; set; }
    public double RiskScore { get; set; }
    public string? ThreatCategory { get; set; }
    public string CorrelationId { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public string? IpAddress { get; set; }
    public string? UserAgent { get; set; }
    public double EstimatedCost { get; set; }
    public bool IsBlocked { get; set; }
}
