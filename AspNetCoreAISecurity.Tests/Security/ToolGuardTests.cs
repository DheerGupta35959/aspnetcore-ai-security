using AspNetCoreAISecurity.Security.ToolGuard;
using Xunit;

namespace AspNetCoreAISecurity.Tests.Security;

public sealed class ToolGuardTests
{
    private readonly ToolGuard _sut;

    public ToolGuardTests()
    {
        _sut = new ToolGuard();
    }

    [Fact]
    public async Task AuthorizeToolAsync_AdminUser_AllowsAllTools()
    {
        var result = await _sut.AuthorizeToolAsync("CreateInvoice", "admin-user", "Admin");

        Assert.True(result.IsAuthorized);
        Assert.True(result.HasPermission);
    }

    [Fact]
    public async Task AuthorizeToolAsync_FinanceUser_CreateInvoice_Allows()
    {
        var result = await _sut.AuthorizeToolAsync("CreateInvoice", "finance-user", "Finance");

        Assert.True(result.IsAuthorized);
        Assert.True(result.HasPermission);
    }

    [Fact]
    public async Task AuthorizeToolAsync_SupportUser_DeleteEmployee_Denies()
    {
        var result = await _sut.AuthorizeToolAsync("DeleteEmployee", "support-user", "Support");

        Assert.False(result.IsAuthorized);
        Assert.False(result.HasPermission);
        Assert.Contains("does not have permission", result.DeniedReason);
    }

    [Fact]
    public async Task AuthorizeToolAsync_FinanceUser_RefundCustomer_OwnershipMismatch_Denies()
    {
        // Finance role doesn't have RefundCustomer permission; use FinanceManager
        var result = await _sut.AuthorizeToolAsync("RefundCustomer", "finance-mgr", "FinanceManager", "other-user");

        Assert.False(result.IsOwnershipValidated);
        Assert.NotNull(result.OwnershipDetails);
    }

    [Fact]
    public async Task AuthorizeToolAsync_UnknownTool_Denies()
    {
        var result = await _sut.AuthorizeToolAsync("UnknownTool", "user1", "Admin");

        Assert.False(result.IsAuthorized);
        Assert.Contains("does not exist", result.DeniedReason);
    }

    [Fact]
    public async Task AuthorizeToolAsync_UnknownRole_Denies()
    {
        var result = await _sut.AuthorizeToolAsync("CreateInvoice", "user1", "UnknownRole");

        Assert.False(result.IsAuthorized);
        Assert.Contains("has no tool permissions", result.DeniedReason);
    }

    [Fact]
    public async Task AuthorizeToolAsync_GetSalesReport_SalesUser_Allows()
    {
        var result = await _sut.AuthorizeToolAsync("GetSalesReport", "sales-user", "Sales");

        Assert.True(result.IsAuthorized);
        Assert.True(result.HasPermission);
    }

    [Fact]
    public async Task AuthorizeToolAsync_ModerateContent_Moderator_Allows()
    {
        var result = await _sut.AuthorizeToolAsync("ModerateContent", "mod-user", "Moderator");

        Assert.True(result.IsAuthorized);
    }

    [Fact]
    public async Task GetAllowedToolsAsync_Admin_ReturnsWildcard()
    {
        var tools = await _sut.GetAllowedToolsAsync("admin", "Admin");

        Assert.Contains("*", tools);
    }

    [Fact]
    public async Task GetAllowedToolsAsync_Finance_ReturnsFinanceTools()
    {
        var tools = await _sut.GetAllowedToolsAsync("finance-user", "Finance");

        Assert.Contains("CreateInvoice", tools);
        Assert.Contains("GetSalesReport", tools);
        Assert.DoesNotContain("DeleteEmployee", tools);
    }

    [Fact]
    public async Task GetAllowedToolsAsync_User_ReturnsBasicTools()
    {
        var tools = await _sut.GetAllowedToolsAsync("user1", "User");

        Assert.Contains("SearchCustomer", tools);
        Assert.Contains("CreateSupportTicket", tools);
        Assert.DoesNotContain("DeleteInvoice", tools);
    }

    [Fact]
    public async Task RegisterTool_NewTool_AuthorizesCorrectly()
    {
        _sut.RegisterTool("NewCustomTool", "Custom", new[] { "Admin", "Specialist" }, false, "A new custom tool");
        _sut.SetRolePermissions("Specialist", new[] { "NewCustomTool" });

        var result = await _sut.AuthorizeToolAsync("NewCustomTool", "specialist", "Specialist");

        Assert.True(result.IsAuthorized);
    }

    [Fact]
    public async Task HasPermissionAsync_ExistingTool_ReturnsTrue()
    {
        var result = await _sut.HasPermissionAsync("user1", "CreateInvoice");

        Assert.True(result);
    }

    [Fact]
    public async Task HasPermissionAsync_NonExistentTool_ReturnsFalse()
    {
        var result = await _sut.HasPermissionAsync("user1", "NonExistentTool");

        Assert.False(result);
    }

    [Fact]
    public void GetRegisteredTools_ReturnsAllTools()
    {
        var tools = _sut.GetRegisteredTools();

        Assert.NotEmpty(tools);
        Assert.True(tools.Count >= 10);
    }
}
