namespace AspNetCoreAISecurity.Domain.ValueObjects;

public sealed record AiAuthorizationResult(
    bool IsAuthorized,
    string UserId,
    IReadOnlyList<string> Roles,
    IReadOnlyList<string> Permissions,
    bool IsAuthenticated,
    bool HasRequiredRole,
    bool HasRequiredPermission,
    string? DeniedReason = null,
    Dictionary<string, object>? Context = null)
{
    public static AiAuthorizationResult Authorized(string userId, IReadOnlyList<string> roles, IReadOnlyList<string> permissions) =>
        new(true, userId, roles, permissions, true, true, true);

    public static AiAuthorizationResult Denied(string userId, string reason) =>
        new(false, userId, Array.Empty<string>(), Array.Empty<string>(), false, false, false, reason);
}
