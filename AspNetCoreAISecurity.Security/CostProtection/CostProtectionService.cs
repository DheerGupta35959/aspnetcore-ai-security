using System.Collections.Concurrent;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Security.CostProtection;

public sealed class CostProtectionService : ICostProtectionService
{
    private readonly ConcurrentDictionary<string, UserCostTracker> _userTrackers = new();
    private readonly CostConfiguration _configuration;

    public CostProtectionService() : this(new CostConfiguration())
    {
    }

    public CostProtectionService(CostConfiguration configuration)
    {
        _configuration = configuration;
    }

    public Task<CostBudgetResult> CheckBudgetAsync(string userId, string model, int estimatedTokens,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var tracker = _userTrackers.GetOrAdd(userId, _ => new UserCostTracker());
        var estimatedCost = EstimateCost(model, estimatedTokens);

        // Check daily budget
        if (tracker.DailySpend + estimatedCost > _configuration.DailyBudgetPerUser)
        {
            return Task.FromResult(new CostBudgetResult(
                false,
                tracker.DailySpend,
                _configuration.DailyBudgetPerUser,
                estimatedCost,
                userId,
                "daily",
                model,
                $"Daily budget exceeded: {tracker.DailySpend:F4} + {estimatedCost:F4} > {_configuration.DailyBudgetPerUser:F4}",
                DateTime.UtcNow.Date.AddDays(1)));
        }

        // Check monthly budget
        if (tracker.MonthlySpend + estimatedCost > _configuration.MonthlyBudgetPerUser)
        {
            return Task.FromResult(new CostBudgetResult(
                false,
                tracker.MonthlySpend,
                _configuration.MonthlyBudgetPerUser,
                estimatedCost,
                userId,
                "monthly",
                model,
                $"Monthly budget exceeded: {tracker.MonthlySpend:F4} + {estimatedCost:F4} > {_configuration.MonthlyBudgetPerUser:F4}",
                new DateTime(DateTime.UtcNow.Year, DateTime.UtcNow.Month, 1).AddMonths(1)));
        }

        // Check request count limit
        var periodRequests = tracker.GetRequestCount(TimeSpan.FromMinutes(1));
        if (periodRequests >= _configuration.MaxRequestsPerMinute)
        {
            return Task.FromResult(new CostBudgetResult(
                false,
                periodRequests,
                _configuration.MaxRequestsPerMinute,
                estimatedCost,
                userId,
                "rate",
                model,
                $"Request rate exceeded: {periodRequests} requests in the last minute"));
        }

        return Task.FromResult(new CostBudgetResult(
            true, tracker.DailySpend, _configuration.DailyBudgetPerUser, estimatedCost, userId, "daily", model));
    }

    public Task<bool> RecordUsageAsync(string userId, string model, int promptTokens, int completionTokens,
        double cost, string correlationId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var tracker = _userTrackers.GetOrAdd(userId, _ => new UserCostTracker());
        tracker.RecordUsage(promptTokens, completionTokens, cost);

        return Task.FromResult(true);
    }

    public Task<double> GetDailySpendAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_userTrackers.TryGetValue(userId, out var tracker))
            return Task.FromResult(tracker.DailySpend);
        return Task.FromResult(0.0);
    }

    public Task<double> GetMonthlySpendAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (_userTrackers.TryGetValue(userId, out var tracker))
            return Task.FromResult(tracker.MonthlySpend);
        return Task.FromResult(0.0);
    }

    public Task<bool> IsSuspiciousUsageAsync(string userId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (!_userTrackers.TryGetValue(userId, out var tracker))
            return Task.FromResult(false);

        // Check for suspicious patterns
        var requestCount = tracker.GetRequestCount(TimeSpan.FromMinutes(5));
        var tokenVelocity = tracker.GetTokenVelocity(TimeSpan.FromMinutes(5));

        var isSuspicious = requestCount > _configuration.MaxRequestsPerMinute * 5
                           || tokenVelocity > _configuration.MaxTokensPerMinute * 5
                           || tracker.DailySpend > _configuration.DailyBudgetPerUser * 0.8;

        return Task.FromResult(isSuspicious);
    }

    public void ResetUserTracker(string userId)
    {
        _userTrackers.TryRemove(userId, out _);
    }

    private double EstimateCost(string model, int tokens)
    {
        var pricing = _configuration.ModelPricing.GetValueOrDefault(model.ToLowerInvariant(),
            _configuration.DefaultPricing);
        return tokens * pricing.InputCostPerToken;
    }

    public sealed class CostConfiguration
    {
        public double DailyBudgetPerUser { get; set; } = 10.0;  // $10/day
        public double MonthlyBudgetPerUser { get; set; } = 200.0;  // $200/month
        public int MaxRequestsPerMinute { get; set; } = 60;
        public int MaxTokensPerMinute { get; set; } = 100000;
        public int MaxTokensPerRequest { get; set; } = 32000;
        public ModelPricing DefaultPricing { get; set; } = new();
        public Dictionary<string, ModelPricing> ModelPricing { get; set; } = new(StringComparer.OrdinalIgnoreCase)
        {
            ["gpt-4"] = new(0.03, 0.06),
            ["gpt-4-turbo"] = new(0.01, 0.03),
            ["gpt-4o"] = new(0.005, 0.015),
            ["gpt-3.5-turbo"] = new(0.0015, 0.002),
            ["claude-3-opus"] = new(0.015, 0.075),
            ["claude-3-sonnet"] = new(0.003, 0.015),
            ["claude-3-haiku"] = new(0.00025, 0.00125),
            ["gemini-pro"] = new(0.001, 0.002),
            ["gemini-ultra"] = new(0.01, 0.03),
            ["llama3"] = new(0.0005, 0.0005),
            ["mistral"] = new(0.0005, 0.0005),
            ["command-r"] = new(0.015, 0.015),
        };
    }

    public sealed record ModelPricing(
        double InputCostPerToken = 0.001,
        double OutputCostPerToken = 0.002);

    private sealed class UserCostTracker
    {
        private readonly object _lock = new();
        private readonly List<UsageRecord> _usage = new();

        public double DailySpend
        {
            get
            {
                lock (_lock)
                {
                    var today = DateTime.UtcNow.Date;
                    return _usage
                        .Where(u => u.Timestamp.Date == today)
                        .Sum(u => u.Cost);
                }
            }
        }

        public double MonthlySpend
        {
            get
            {
                lock (_lock)
                {
                    var monthStart = new DateTime(DateTime.UtcNow.Year, DateTime.UtcNow.Month, 1);
                    return _usage
                        .Where(u => u.Timestamp >= monthStart)
                        .Sum(u => u.Cost);
                }
            }
        }

        public int GetRequestCount(TimeSpan window)
        {
            lock (_lock)
            {
                var cutoff = DateTime.UtcNow - window;
                return _usage.Count(u => u.Timestamp >= cutoff);
            }
        }

        public int GetTokenVelocity(TimeSpan window)
        {
            lock (_lock)
            {
                var cutoff = DateTime.UtcNow - window;
                return _usage
                    .Where(u => u.Timestamp >= cutoff)
                    .Sum(u => u.PromptTokens + u.CompletionTokens);
            }
        }

        public void RecordUsage(int promptTokens, int completionTokens, double cost)
        {
            lock (_lock)
            {
                _usage.Add(new UsageRecord(promptTokens, completionTokens, cost, DateTime.UtcNow));

                // Cleanup old records (older than 31 days)
                var cutoff = DateTime.UtcNow.AddDays(-31);
                _usage.RemoveAll(u => u.Timestamp < cutoff);
            }
        }

        private sealed record UsageRecord(
            int PromptTokens,
            int CompletionTokens,
            double Cost,
            DateTime Timestamp);
    }
}
