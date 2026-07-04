using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class ModelUsage
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public ModelProvider Provider { get; set; }
    public string ModelName { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public int PromptTokens { get; set; }
    public int CompletionTokens { get; set; }
    public int TotalTokens { get; set; }
    public double EstimatedCost { get; set; }
    public long LatencyMs { get; set; }
    public string? ToolName { get; set; }
    public string CorrelationId { get; set; } = string.Empty;
    public bool IsSuccessful { get; set; }
    public string? ErrorMessage { get; set; }
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
}
