using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Security.ToolGuard;

public sealed class ToolGuard : IToolGuard
{
    private readonly Dictionary<string, ToolDefinition> _tools;
    private readonly Dictionary<string, string[]> _rolePermissions;

    public ToolGuard()
    {
        _tools = LoadDefaultTools();
        _rolePermissions = LoadDefaultRolePermissions();
    }

    public Task<ToolAuthorizationResult> AuthorizeToolAsync(string toolName, string userId, string userRole,
        string? resourceOwnerId = null, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        // Check if tool exists
        if (!_tools.TryGetValue(toolName, out var tool))
        {
            return Task.FromResult(ToolAuthorizationResult.Denied(toolName, userId, userRole,
                $"Tool '{toolName}' does not exist"));
        }

        // Check role permission
        if (!_rolePermissions.TryGetValue(userRole, out var allowedTools))
        {
            return Task.FromResult(ToolAuthorizationResult.Denied(toolName, userId, userRole,
                $"Role '{userRole}' has no tool permissions"));
        }

        var hasPermission = allowedTools.Contains(toolName) || allowedTools.Contains("*");

        if (!hasPermission)
        {
            return Task.FromResult(ToolAuthorizationResult.Denied(toolName, userId, userRole,
                $"Role '{userRole}' does not have permission to use tool '{toolName}'"));
        }

        // Ownership validation
        var isOwnershipValidated = true;
        string? ownershipDetails = null;

        if (tool.RequiresOwnership && !string.IsNullOrEmpty(resourceOwnerId))
        {
            isOwnershipValidated = string.Equals(userId, resourceOwnerId, StringComparison.OrdinalIgnoreCase);
            if (!isOwnershipValidated)
            {
                ownershipDetails = $"Resource owned by '{resourceOwnerId}', but user is '{userId}'";
            }
        }

        return Task.FromResult(new ToolAuthorizationResult(
            true, toolName, userId, userRole,
            hasPermission, isOwnershipValidated,
            true, true,
            isOwnershipValidated ? null : "Ownership validation failed",
            ownershipDetails));
    }

    public Task<bool> HasPermissionAsync(string userId, string toolName, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var hasTool = _tools.ContainsKey(toolName);
        return Task.FromResult(hasTool);
    }

    public Task<IReadOnlyList<string>> GetAllowedToolsAsync(string userId, string userRole,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!_rolePermissions.TryGetValue(userRole, out var tools))
        {
            return Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());
        }

        return Task.FromResult<IReadOnlyList<string>>(tools.ToList().AsReadOnly());
    }

    public Task LogToolExecutionAsync(string toolName, string userId, string userRole, bool isAuthorized,
        string correlationId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        // Logging is handled by the audit service in production
        return Task.CompletedTask;
    }

    public void RegisterTool(string name, string category, string[] requiredRoles,
        bool requiresOwnership = false, string? description = null)
    {
        _tools[name] = new ToolDefinition(name, category, requiredRoles, requiresOwnership, description);
    }

    public void SetRolePermissions(string role, string[] allowedTools)
    {
        _rolePermissions[role] = allowedTools;
    }

    public IReadOnlyDictionary<string, ToolDefinition> GetRegisteredTools() =>
        _tools.AsReadOnly();

    private static Dictionary<string, ToolDefinition> LoadDefaultTools()
    {
        return new Dictionary<string, ToolDefinition>
        {
            ["CreateInvoice"] = new("CreateInvoice", "Finance", new[] { "Admin", "Finance" }, false, "Create a new invoice"),
            ["DeleteInvoice"] = new("DeleteInvoice", "Finance", new[] { "Admin", "Finance" }, true, "Delete an existing invoice"),
            ["RefundCustomer"] = new("RefundCustomer", "Finance", new[] { "Admin", "FinanceManager" }, true, "Process customer refund"),
            ["SearchEmployee"] = new("SearchEmployee", "HR", new[] { "Admin", "HR", "Manager" }, false, "Search employee records"),
            ["SearchCustomer"] = new("SearchCustomer", "CRM", new[] { "Admin", "Support", "Sales", "Finance" }, false, "Search customer records"),
            ["GetSalesReport"] = new("GetSalesReport", "Analytics", new[] { "Admin", "Finance", "Sales", "Manager" }, false, "Get sales report"),
            ["UpdateCustomer"] = new("UpdateCustomer", "CRM", new[] { "Admin", "Support", "Sales" }, true, "Update customer information"),
            ["CreateSupportTicket"] = new("CreateSupportTicket", "Support", new[] { "Admin", "Support", "Sales" }, false, "Create a support ticket"),
            ["DeleteEmployee"] = new("DeleteEmployee", "HR", new[] { "Admin", "HRManager" }, true, "Delete employee record"),
            ["ViewPayroll"] = new("ViewPayroll", "Finance", new[] { "Admin", "Finance", "HRManager" }, true, "View payroll information"),
            ["GenerateReport"] = new("GenerateReport", "Analytics", new[] { "Admin", "Manager", "Analyst" }, false, "Generate analytics report"),
            ["ModerateContent"] = new("ModerateContent", "Moderation", new[] { "Admin", "Moderator" }, false, "Moderate user content"),
            ["AccessAuditLogs"] = new("AccessAuditLogs", "Security", new[] { "Admin", "SecurityAuditor" }, true, "Access audit logs"),
            ["ManageUsers"] = new("ManageUsers", "Admin", new[] { "Admin" }, false, "Manage user accounts"),
            ["ConfigureSystem"] = new("ConfigureSystem", "Admin", new[] { "Admin" }, false, "Configure system settings"),
        };
    }

    private static Dictionary<string, string[]> LoadDefaultRolePermissions()
    {
        return new Dictionary<string, string[]>
        {
            ["Admin"] = new[] { "*" },
            ["Finance"] = new[] { "CreateInvoice", "DeleteInvoice", "SearchCustomer", "GetSalesReport", "ViewPayroll" },
            ["FinanceManager"] = new[] { "CreateInvoice", "DeleteInvoice", "RefundCustomer", "SearchCustomer", "GetSalesReport", "ViewPayroll" },
            ["Support"] = new[] { "SearchCustomer", "UpdateCustomer", "CreateSupportTicket", "ModerateContent" },
            ["Sales"] = new[] { "SearchCustomer", "UpdateCustomer", "CreateSupportTicket", "GetSalesReport" },
            ["HR"] = new[] { "SearchEmployee" },
            ["HRManager"] = new[] { "SearchEmployee", "DeleteEmployee", "ViewPayroll" },
            ["Manager"] = new[] { "SearchEmployee", "SearchCustomer", "GetSalesReport", "GenerateReport" },
            ["Analyst"] = new[] { "GenerateReport", "GetSalesReport" },
            ["Moderator"] = new[] { "ModerateContent", "SearchCustomer" },
            ["SecurityAuditor"] = new[] { "AccessAuditLogs", "GenerateReport" },
            ["User"] = new[] { "SearchCustomer", "CreateSupportTicket" }
        };
    }

    public sealed record ToolDefinition(
        string Name,
        string Category,
        string[] RequiredRoles,
        bool RequiresOwnership,
        string? Description);
}
