using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface ICostProtectionService
{
    Task<CostBudgetResult> CheckBudgetAsync(string userId, string model, int estimatedTokens,
        CancellationToken cancellationToken = default);
    Task<bool> RecordUsageAsync(string userId, string model, int promptTokens, int completionTokens,
        double cost, string correlationId, CancellationToken cancellationToken = default);
    Task<double> GetDailySpendAsync(string userId, CancellationToken cancellationToken = default);
    Task<double> GetMonthlySpendAsync(string userId, CancellationToken cancellationToken = default);
    Task<bool> IsSuspiciousUsageAsync(string userId, CancellationToken cancellationToken = default);
}
