using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class CostRecord
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public ModelProvider Provider { get; set; }
    public string ModelName { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public string? ApiKeyId { get; set; }
    public int PromptTokens { get; set; }
    public int CompletionTokens { get; set; }
    public double PromptCost { get; set; }
    public double CompletionCost { get; set; }
    public double TotalCost { get; set; }
    public string Currency { get; set; } = "USD";
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public string CorrelationId { get; set; } = string.Empty;
}
