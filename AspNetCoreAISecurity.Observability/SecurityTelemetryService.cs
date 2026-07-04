using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace AspNetCoreAISecurity.Observability;

public sealed class SecurityTelemetryService : IDisposable
{
    private static readonly ActivitySource ActivitySource = new("AspNetCoreAISecurity", "1.0.0");
    private static readonly Meter Meter = new("AspNetCoreAISecurity.Security", "1.0.0");

    // Counters
    private readonly Counter<int> _promptValidations;
    private readonly Counter<int> _blockedRequests;
    private readonly Counter<int> _threatDetections;
    private readonly Counter<int> _toolExecutions;
    private readonly Counter<int> _piiFindings;
    private readonly Counter<int> _rateLimitViolations;
    private readonly Counter<int> _costViolations;

    // Histograms
    private readonly Histogram<double> _riskScoreDistribution;
    private readonly Histogram<long> _requestLatency;
    private readonly Histogram<double> _tokenUsage;
    private readonly Histogram<double> _costDistribution;

    // Gauges
    private readonly ObservableGauge<int> _activeThreats;
    private int _currentActiveThreats;

    public SecurityTelemetryService()
    {
        _promptValidations = Meter.CreateCounter<int>("security.prompt.validations",
            "total", "Number of prompt validations");
        _blockedRequests = Meter.CreateCounter<int>("security.requests.blocked",
            "total", "Number of blocked requests");
        _threatDetections = Meter.CreateCounter<int>("security.threats.detected",
            "total", "Number of threat detections");
        _toolExecutions = Meter.CreateCounter<int>("security.tools.executions",
            "total", "Number of tool executions");
        _piiFindings = Meter.CreateCounter<int>("security.pii.findings",
            "total", "Number of PII findings");
        _rateLimitViolations = Meter.CreateCounter<int>("security.ratelimit.violations",
            "total", "Number of rate limit violations");
        _costViolations = Meter.CreateCounter<int>("security.cost.violations",
            "total", "Number of cost violations");

        _riskScoreDistribution = Meter.CreateHistogram<double>("security.risk.score",
            "score", "Distribution of risk scores");
        _requestLatency = Meter.CreateHistogram<long>("security.request.latency",
            "ms", "Request latency distribution");
        _tokenUsage = Meter.CreateHistogram<double>("security.token.usage",
            "tokens", "Token usage distribution");
        _costDistribution = Meter.CreateHistogram<double>("security.cost.amount",
            "USD", "Cost distribution");

        _activeThreats = Meter.CreateObservableGauge("security.threats.active",
            () => new Measurement<int>(_currentActiveThreats),
            "count", "Number of active threats");
    }

    public Activity? StartPromptValidation(string userId, string? model = null)
    {
        var activity = ActivitySource.StartActivity("ValidatePrompt", ActivityKind.Server);
        activity?.SetTag("user.id", userId);
        activity?.SetTag("model", model);
        _promptValidations.Add(1);
        return activity;
    }

    public void RecordBlockedRequest(string reason, string category)
    {
        _blockedRequests.Add(1);
        using var activity = ActivitySource.StartActivity("BlockedRequest");
        activity?.SetTag("blocked.reason", reason);
        activity?.SetTag("blocked.category", category);
    }

    public void RecordThreatDetection(string category, double riskScore, double confidence)
    {
        _threatDetections.Add(1);
        Interlocked.Increment(ref _currentActiveThreats);
        _riskScoreDistribution.Record(riskScore);
        using var activity = ActivitySource.StartActivity("ThreatDetected");
        activity?.SetTag("threat.category", category);
        activity?.SetTag("threat.riskScore", riskScore);
        activity?.SetTag("threat.confidence", confidence);
    }

    public void RecordToolExecution(string toolName, bool authorized)
    {
        _toolExecutions.Add(1);
        using var activity = ActivitySource.StartActivity("ToolExecution");
        activity?.SetTag("tool.name", toolName);
        activity?.SetTag("tool.authorized", authorized);
    }

    public void RecordPiiFinding(string category, string action)
    {
        _piiFindings.Add(1);
        using var activity = ActivitySource.StartActivity("PiiDetected");
        activity?.SetTag("pii.category", category);
        activity?.SetTag("pii.action", action);
    }

    public void RecordRateLimitViolation(string limitType)
    {
        _rateLimitViolations.Add(1);
        using var activity = ActivitySource.StartActivity("RateLimitViolation");
        activity?.SetTag("ratelimit.type", limitType);
    }

    public void RecordCostViolation(string reason)
    {
        _costViolations.Add(1);
        using var activity = ActivitySource.StartActivity("CostViolation");
        activity?.SetTag("cost.reason", reason);
    }

    public void RecordRequestLatency(long latencyMs)
    {
        _requestLatency.Record(latencyMs);
    }

    public void RecordTokenUsage(int promptTokens, int completionTokens)
    {
        _tokenUsage.Record(promptTokens + completionTokens);
    }

    public void RecordCost(double cost)
    {
        _costDistribution.Record(cost);
    }

    public void ResolveThreat()
    {
        Interlocked.Decrement(ref _currentActiveThreats);
    }

    public void Dispose()
    {
        ActivitySource.Dispose();
        Meter.Dispose();
    }
}
