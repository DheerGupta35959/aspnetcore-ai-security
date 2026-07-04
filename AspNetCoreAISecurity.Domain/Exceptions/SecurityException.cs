using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Exceptions;

public class SecurityException : Exception
{
    public ThreatCategory ThreatCategory { get; }
    public RiskLevel RiskLevel { get; }
    public string CorrelationId { get; }
    public RecommendedAction RecommendedAction { get; }

    public SecurityException(string message, ThreatCategory category = ThreatCategory.PolicyViolation,
        RiskLevel riskLevel = RiskLevel.High, string? correlationId = null,
        RecommendedAction action = RecommendedAction.Block)
        : base(message)
    {
        ThreatCategory = category;
        RiskLevel = riskLevel;
        CorrelationId = correlationId ?? Guid.NewGuid().ToString();
        RecommendedAction = action;
    }
}

public class PromptInjectionException : SecurityException
{
    public PromptInjectionException(string message, string? correlationId = null)
        : base(message, ThreatCategory.PromptInjection, RiskLevel.Critical, correlationId) { }
}

public class JailbreakException : SecurityException
{
    public JailbreakException(string message, string? correlationId = null)
        : base(message, ThreatCategory.JailbreakAttempt, RiskLevel.Critical, correlationId) { }
}

public class UnauthorizedToolException : SecurityException
{
    public UnauthorizedToolException(string toolName, string userId, string? correlationId = null)
        : base($"Unauthorized tool access: {toolName} by user {userId}",
            ThreatCategory.ToolAbuse, RiskLevel.High, correlationId) { }
}

public class RateLimitExceededException : SecurityException
{
    public TimeSpan? RetryAfter { get; }

    public RateLimitExceededException(string limitType, TimeSpan? retryAfter = null, string? correlationId = null)
        : base($"Rate limit exceeded: {limitType}",
            ThreatCategory.TokenAbuse, RiskLevel.Medium, correlationId, RecommendedAction.Block)
    {
        RetryAfter = retryAfter;
    }
}

public class CostBudgetExceededException : SecurityException
{
    public CostBudgetExceededException(string userId, double currentSpend, double budget, string? correlationId = null)
        : base($"Cost budget exceeded for user {userId}: {currentSpend}/{budget}",
            ThreatCategory.CostAbuse, RiskLevel.Medium, correlationId) { }
}
