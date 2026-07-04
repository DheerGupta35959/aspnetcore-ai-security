namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class PromptVersion
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public Guid PromptTemplateId { get; set; }
    public string Version { get; set; } = string.Empty;
    public string TemplateContent { get; set; } = string.Empty;
    public string ChangeDescription { get; set; } = string.Empty;
    public string ChangedBy { get; set; } = string.Empty;
    public DateTime ChangedAt { get; set; } = DateTime.UtcNow;
    public bool IsApproved { get; set; }
    public string? ApprovedBy { get; set; }
    public DateTime? ApprovedAt { get; set; }
    public int RiskScore { get; set; }
    public PromptTemplate? PromptTemplate { get; set; }
}
