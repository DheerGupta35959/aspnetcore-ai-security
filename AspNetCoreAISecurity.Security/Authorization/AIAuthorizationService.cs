using System.Collections.Concurrent;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Security.Authorization;

public sealed class AIAuthorizationService : IAIAuthorizationService
{
    private readonly ConcurrentDictionary<string, UserAuthorization> _userAuthStore = new();

    public AIAuthorizationService()
    {
        SeedDefaultUsers();
    }

    public Task<AiAuthorizationResult> AuthorizeRequestAsync(string userId, string? requiredRole = null,
        string? requiredPermission = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!_userAuthStore.TryGetValue(userId, out var userAuth))
        {
            return Task.FromResult(AiAuthorizationResult.Denied(userId, "User not found"));
        }

        if (!userAuth.IsActive)
        {
            return Task.FromResult(AiAuthorizationResult.Denied(userId, "User account is deactivated"));
        }

        var hasRequiredRole = string.IsNullOrEmpty(requiredRole) ||
                              userAuth.Roles.Contains(requiredRole, StringComparer.OrdinalIgnoreCase);

        var hasRequiredPermission = string.IsNullOrEmpty(requiredPermission) ||
                                    userAuth.Permissions.Contains(requiredPermission, StringComparer.OrdinalIgnoreCase);

        if (!hasRequiredRole && !string.IsNullOrEmpty(requiredRole))
        {
            return Task.FromResult(AiAuthorizationResult.Denied(userId,
                $"User does not have required role: {requiredRole}"));
        }

        if (!hasRequiredPermission && !string.IsNullOrEmpty(requiredPermission))
        {
            return Task.FromResult(AiAuthorizationResult.Denied(userId,
                $"User does not have required permission: {requiredPermission}"));
        }

        return Task.FromResult(AiAuthorizationResult.Authorized(userId,
            userAuth.Roles.ToList().AsReadOnly(),
            userAuth.Permissions.ToList().AsReadOnly()));
    }

    public Task<bool> ValidateUserIdentityAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(_userAuthStore.ContainsKey(userId) && _userAuthStore[userId].IsActive);
    }

    public Task<IReadOnlyList<string>> GetUserRolesAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_userAuthStore.TryGetValue(userId, out var userAuth))
            return Task.FromResult<IReadOnlyList<string>>(userAuth.Roles.ToList().AsReadOnly());
        return Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());
    }

    public Task<IReadOnlyList<string>> GetUserPermissionsAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_userAuthStore.TryGetValue(userId, out var userAuth))
            return Task.FromResult<IReadOnlyList<string>>(userAuth.Permissions.ToList().AsReadOnly());
        return Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());
    }

    public Task<bool> HasRoleAsync(string userId, string role, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_userAuthStore.TryGetValue(userId, out var userAuth))
            return Task.FromResult(userAuth.Roles.Contains(role, StringComparer.OrdinalIgnoreCase));
        return Task.FromResult(false);
    }

    public Task<bool> HasPermissionAsync(string userId, string permission, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_userAuthStore.TryGetValue(userId, out var userAuth))
            return Task.FromResult(userAuth.Permissions.Contains(permission, StringComparer.OrdinalIgnoreCase));
        return Task.FromResult(false);
    }

    public void RegisterUser(string userId, string[] roles, string[] permissions, bool isActive = true)
    {
        _userAuthStore[userId] = new UserAuthorization(userId, roles, permissions, isActive);
    }

    public void DeactivateUser(string userId)
    {
        if (_userAuthStore.TryGetValue(userId, out var userAuth))
            _userAuthStore[userId] = userAuth with { IsActive = false };
    }

    public void ActivateUser(string userId)
    {
        if (_userAuthStore.TryGetValue(userId, out var userAuth))
            _userAuthStore[userId] = userAuth with { IsActive = true };
    }

    public void AddRole(string userId, string role)
    {
        if (_userAuthStore.TryGetValue(userId, out var userAuth))
        {
            var roles = userAuth.Roles.Concat(new[] { role }).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            _userAuthStore[userId] = userAuth with { Roles = roles };
        }
    }

    public void AddPermission(string userId, string permission)
    {
        if (_userAuthStore.TryGetValue(userId, out var userAuth))
        {
            var permissions = userAuth.Permissions.Concat(new[] { permission })
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            _userAuthStore[userId] = userAuth with { Permissions = permissions };
        }
    }

    private void SeedDefaultUsers()
    {
        RegisterUser("admin", new[] { "Admin", "Manager", "SecurityAuditor" },
            new[] { "*", "ai:request", "ai:admin", "tools:*", "audit:read", "audit:write", "config:read", "config:write" });

        RegisterUser("security-auditor", new[] { "SecurityAuditor" },
            new[] { "audit:read", "audit:export", "tools:read", "dashboard:read" });

        RegisterUser("developer", new[] { "Developer" },
            new[] { "ai:request", "tools:read", "config:read", "dashboard:read" });

        RegisterUser("finance-user", new[] { "Finance" },
            new[] { "ai:request", "tools:CreateInvoice", "tools:GetSalesReport", "tools:SearchCustomer", "tools:ViewPayroll" });

        RegisterUser("support-user", new[] { "Support" },
            new[] { "ai:request", "tools:SearchCustomer", "tools:UpdateCustomer", "tools:CreateSupportTicket" });
    }

    private sealed record UserAuthorization(
        string UserId,
        string[] Roles,
        string[] Permissions,
        bool IsActive);
}
