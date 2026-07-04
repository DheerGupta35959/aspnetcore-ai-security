using AspNetCoreAISecurity.Security.Authorization;
using Xunit;

namespace AspNetCoreAISecurity.Tests.Security;

public sealed class AuthorizationServiceTests
{
    private readonly AIAuthorizationService _sut;

    public AuthorizationServiceTests()
    {
        _sut = new AIAuthorizationService();
    }

    [Fact]
    public async Task AuthorizeRequestAsync_AdminUser_ReturnsAuthorized()
    {
        var result = await _sut.AuthorizeRequestAsync("admin");

        Assert.True(result.IsAuthorized);
        Assert.Contains("Admin", result.Roles);
    }

    [Fact]
    public async Task AuthorizeRequestAsync_UnknownUser_ReturnsDenied()
    {
        var result = await _sut.AuthorizeRequestAsync("unknown-user");

        Assert.False(result.IsAuthorized);
        Assert.Contains("not found", result.DeniedReason);
    }

    [Fact]
    public async Task AuthorizeRequestAsync_RequiredRole_UserHasRole_ReturnsAuthorized()
    {
        var result = await _sut.AuthorizeRequestAsync("finance-user", requiredRole: "Finance");

        Assert.True(result.IsAuthorized);
        Assert.True(result.HasRequiredRole);
    }

    [Fact]
    public async Task AuthorizeRequestAsync_RequiredRole_UserLacksRole_ReturnsDenied()
    {
        var result = await _sut.AuthorizeRequestAsync("finance-user", requiredRole: "SecurityAuditor");

        Assert.False(result.IsAuthorized);
        Assert.False(result.HasRequiredRole);
    }

    [Fact]
    public async Task AuthorizeRequestAsync_RequiredPermission_UserHasPermission_ReturnsAuthorized()
    {
        var result = await _sut.AuthorizeRequestAsync("admin", requiredPermission: "ai:admin");

        Assert.True(result.IsAuthorized);
        Assert.True(result.HasRequiredPermission);
    }

    [Fact]
    public async Task ValidateUserIdentityAsync_ExistingUser_ReturnsTrue()
    {
        var result = await _sut.ValidateUserIdentityAsync("admin");

        Assert.True(result);
    }

    [Fact]
    public async Task ValidateUserIdentityAsync_NonExistingUser_ReturnsFalse()
    {
        var result = await _sut.ValidateUserIdentityAsync("nonexistent");

        Assert.False(result);
    }

    [Fact]
    public async Task GetUserRolesAsync_ExistingUser_ReturnsRoles()
    {
        var roles = await _sut.GetUserRolesAsync("admin");

        Assert.NotEmpty(roles);
        Assert.Contains("Admin", roles);
    }

    [Fact]
    public async Task GetUserPermissionsAsync_AdminUser_ContainsWildcard()
    {
        var permissions = await _sut.GetUserPermissionsAsync("admin");

        Assert.Contains("*", permissions);
    }

    [Fact]
    public async Task HasRoleAsync_UserHasRole_ReturnsTrue()
    {
        var result = await _sut.HasRoleAsync("support-user", "Support");

        Assert.True(result);
    }

    [Fact]
    public async Task HasRoleAsync_UserLacksRole_ReturnsFalse()
    {
        var result = await _sut.HasRoleAsync("support-user", "Finance");

        Assert.False(result);
    }

    [Fact]
    public async Task HasPermissionAsync_UserHasPermission_ReturnsTrue()
    {
        var result = await _sut.HasPermissionAsync("support-user", "tools:SearchCustomer");

        Assert.True(result);
    }

    [Fact]
    public async Task RegisterUser_NewUser_CanAuthorize()
    {
        _sut.RegisterUser("new-user", new[] { "Developer" }, new[] { "ai:request" });

        var result = await _sut.AuthorizeRequestAsync("new-user");

        Assert.True(result.IsAuthorized);
    }

    [Fact]
    public async Task DeactivateUser_UserCannotAuthorize()
    {
        _sut.RegisterUser("temp-user", new[] { "User" }, new[] { "ai:request" });
        _sut.DeactivateUser("temp-user");

        var result = await _sut.AuthorizeRequestAsync("temp-user");

        Assert.False(result.IsAuthorized);
    }

    [Fact]
    public async Task AddRole_UserGetsNewRole()
    {
        _sut.RegisterUser("role-test", new[] { "User" }, new[] { "ai:request" });
        _sut.AddRole("role-test", "Manager");

        var roles = await _sut.GetUserRolesAsync("role-test");
        Assert.Contains("Manager", roles);
    }
}
