namespace AspNetCoreAISecurity.Domain.Enums;

public enum ThreatCategory
{
    None,
    PromptInjection,
    JailbreakAttempt,
    DataExfiltration,
    ContextPoisoning,
    RagPoisoning,
    ToolAbuse,
    UnauthorizedAccess,
    SensitiveDataLeakage,
    TokenAbuse,
    CostAbuse,
    ModelMisuse,
    SystemPromptExtraction,
    InstructionOverride,
    RoleEscalation,
    PolicyViolation
}
