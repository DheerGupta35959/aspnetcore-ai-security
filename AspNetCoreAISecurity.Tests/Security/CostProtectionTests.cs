using AspNetCoreAISecurity.Security.CostProtection;
using Xunit;

namespace AspNetCoreAISecurity.Tests.Security;

public sealed class CostProtectionTests
{
    private readonly CostProtectionService _sut;

    public CostProtectionTests()
    {
        var config = new CostProtectionService.CostConfiguration
        {
            DailyBudgetPerUser = 10.0,
            MonthlyBudgetPerUser = 200.0,
            MaxRequestsPerMinute = 60
        };
        _sut = new CostProtectionService(config);
    }

    [Fact]
    public async Task CheckBudgetAsync_WithinBudget_ReturnsWithinBudget()
    {
        // GPT-4 costs $0.03/1K input tokens, so 100 tokens = $0.003 which is under $10 budget
        var result = await _sut.CheckBudgetAsync("user1", "gpt-4", 100);

        Assert.True(result.IsWithinBudget);
    }

    [Fact]
    public async Task CheckBudgetAsync_ExceedsDailyBudget_ReturnsExceeded()
    {
        // Simulate spending close to daily budget
        for (int i = 0; i < 6; i++)
        {
            await _sut.RecordUsageAsync("big-spender", "gpt-4", 50000, 5000, 2.0, Guid.NewGuid().ToString());
        }

        var result = await _sut.CheckBudgetAsync("big-spender", "gpt-4", 1000);

        // After spending $12, budget should be exceeded
        Assert.False(result.IsWithinBudget);
        Assert.True(result.CurrentSpend >= result.BudgetLimit);
    }

    [Fact]
    public async Task RecordUsageAsync_UpdatesDailySpend()
    {
        await _sut.RecordUsageAsync("user2", "gpt-4", 1000, 200, 0.05, "corr-1");

        var dailySpend = await _sut.GetDailySpendAsync("user2");

        Assert.True(dailySpend > 0);
    }

    [Fact]
    public async Task GetDailySpendAsync_NewUser_ReturnsZero()
    {
        var spend = await _sut.GetDailySpendAsync("new-user");

        Assert.Equal(0, spend);
    }

    [Fact]
    public async Task GetMonthlySpendAsync_NewUser_ReturnsZero()
    {
        var spend = await _sut.GetMonthlySpendAsync("new-user");

        Assert.Equal(0, spend);
    }

    [Fact]
    public async Task IsSuspiciousUsageAsync_NormalUsage_ReturnsFalse()
    {
        await _sut.RecordUsageAsync("normal-user", "gpt-4", 500, 200, 0.02, "corr-1");

        var suspicious = await _sut.IsSuspiciousUsageAsync("normal-user");

        Assert.False(suspicious);
    }

    [Fact]
    public async Task CheckBudgetAsync_UnknownModel_UsesDefaultPricing()
    {
        // Default pricing is $0.001/1K input, so 10 tokens = very small cost
        var result = await _sut.CheckBudgetAsync("user3", "unknown-model", 10);

        Assert.True(result.IsWithinBudget);
    }

    [Fact]
    public async Task GetDailySpendAsync_MultipleRecords_Accumulates()
    {
        for (int i = 0; i < 3; i++)
        {
            await _sut.RecordUsageAsync("accum-user", "gpt-4", 1000, 200, 0.05, $"corr-{i}");
        }

        var spend = await _sut.GetDailySpendAsync("accum-user");

        Assert.True(spend >= 0.14); // 3 * 0.05 = 0.15
    }
}
