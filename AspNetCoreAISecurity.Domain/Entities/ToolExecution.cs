using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Entities;

public sealed class ToolExecution
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string ToolName { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public string UserRole { get; set; } = string.Empty;
    public bool IsAuthorized { get; set; }
    public bool IsOwnershipValidated { get; set; }
    public string AuthorizationReason { get; set; } = string.Empty;
    public string? Parameters { get; set; }
    public string Model { get; set; } = string.Empty;
    public string CorrelationId { get; set; } = string.Empty;
    public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    public long ExecutionDurationMs { get; set; }
    public bool IsSuccessful { get; set; }
}
