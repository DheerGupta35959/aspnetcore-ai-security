using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface IAIAuthorizationService
{
    Task<AiAuthorizationResult> AuthorizeRequestAsync(string userId, string? requiredRole = null,
        string? requiredPermission = null, CancellationToken cancellationToken = default);
    Task<bool> ValidateUserIdentityAsync(string userId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<string>> GetUserRolesAsync(string userId, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<string>> GetUserPermissionsAsync(string userId, CancellationToken cancellationToken = default);
    Task<bool> HasRoleAsync(string userId, string role, CancellationToken cancellationToken = default);
    Task<bool> HasPermissionAsync(string userId, string permission, CancellationToken cancellationToken = default);
}
