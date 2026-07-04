using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface IToolGuard
{
    Task<ToolAuthorizationResult> AuthorizeToolAsync(string toolName, string userId, string userRole,
        string? resourceOwnerId = null, CancellationToken cancellationToken = default);
    Task<bool> HasPermissionAsync(string userId, string toolName, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<string>> GetAllowedToolsAsync(string userId, string userRole, CancellationToken cancellationToken = default);
    Task LogToolExecutionAsync(string toolName, string userId, string userRole, bool isAuthorized,
        string correlationId, CancellationToken cancellationToken = default);
}
