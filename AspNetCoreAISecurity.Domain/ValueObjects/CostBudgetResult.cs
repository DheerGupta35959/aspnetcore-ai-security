namespace AspNetCoreAISecurity.Domain.ValueObjects;

public sealed record CostBudgetResult(
    bool IsWithinBudget,
    double CurrentSpend,
    double BudgetLimit,
    double EstimatedCost,
    string UserId,
    string Period,
    string? Model = null,
    string? DeniedReason = null,
    DateTime? ResetAt = null);
