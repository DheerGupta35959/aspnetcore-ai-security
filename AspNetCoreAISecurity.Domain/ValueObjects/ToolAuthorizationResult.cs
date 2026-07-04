namespace AspNetCoreAISecurity.Domain.ValueObjects;

public sealed record ToolAuthorizationResult(
    bool IsAuthorized,
    string ToolName,
    string UserId,
    string UserRole,
    bool HasPermission,
    bool IsOwnershipValidated,
    bool IsWithinRateLimit,
    bool IsWithinCostBudget,
    string? DeniedReason = null,
    string? OwnershipDetails = null)
{
    public static ToolAuthorizationResult Authorized(string toolName, string userId, string userRole) =>
        new(true, toolName, userId, userRole, true, true, true, true);

    public static ToolAuthorizationResult Denied(string toolName, string userId, string userRole, string reason) =>
        new(false, toolName, userId, userRole, false, false, false, false, reason);
}
