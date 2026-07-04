namespace AspNetCoreAISecurity.Domain.Enums;

public enum AuditEventType
{
    PromptValidation,
    ThreatDetection,
    ToolExecution,
    AuthorizationCheck,
    OutputFiltering,
    PiiDetection,
    RateLimitViolation,
    CostViolation,
    RagValidation,
    ModelInvocation,
    SecurityIncident,
    ConfigurationChange,
    TemplateAccess,
    TemplateApproval
}
