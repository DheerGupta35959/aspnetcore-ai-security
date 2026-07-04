namespace AspNetCoreAISecurity.Domain.ValueObjects;

public sealed record SecurityMetrics(
    int TotalRequests,
    int BlockedRequests,
    int AllowedRequests,
    int PromptInjections,
    int JailbreakAttempts,
    int ToolAbuseAttempts,
    int RagViolations,
    int PiiFindings,
    int RateLimitViolations,
    int CostViolations,
    double AverageRiskScore,
    double TotalEstimatedCost,
    long AverageLatencyMs,
    Dictionary<string, int>? ThreatsByCategory = null,
    Dictionary<string, double>? CostByModel = null);
