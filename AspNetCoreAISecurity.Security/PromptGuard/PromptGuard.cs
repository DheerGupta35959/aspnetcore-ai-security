using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Security.PromptGuard;

public sealed class PromptGuard : IPromptGuard
{
    private readonly PromptInjectionDetector _injectionDetector;
    private readonly PromptRiskAnalyzer _riskAnalyzer;

    public PromptGuard() : this(new PromptInjectionDetector())
    {
    }

    public PromptGuard(PromptInjectionDetector injectionDetector)
    {
        _injectionDetector = injectionDetector;
        _riskAnalyzer = new PromptRiskAnalyzer(_injectionDetector);
    }

    public Task<PromptValidationResult> ValidateAsync(string prompt, string? userId = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = Evaluate(prompt);
        return Task.FromResult(result);
    }

    public Task<PromptValidationResult> AnalyzeRiskAsync(string prompt,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(prompt))
            return Task.FromResult(PromptValidationResult.Allowed());

        var injectionResult = _injectionDetector.Detect(prompt);
        var riskAnalysis = _riskAnalyzer.Analyze(prompt);

        var combinedScore = Math.Max(injectionResult.MaxRiskScore, riskAnalysis.OverallScore);
        var threatCategory = injectionResult.PrimaryCategory ?? ThreatCategory.None;
        var riskLevel = combinedScore switch
        {
            >= 0.9 => RiskLevel.Critical,
            >= 0.7 => RiskLevel.High,
            >= 0.4 => RiskLevel.Medium,
            >= 0.1 => RiskLevel.Low,
            _ => RiskLevel.None
        };
        var action = GetRecommendedAction(combinedScore, threatCategory);
        var reasons = new List<string>();

        if (injectionResult.IsInjectionDetected)
            reasons.Add($"Injection detected: {injectionResult.PrimaryCategory} (score: {injectionResult.MaxRiskScore:F2})");

        foreach (var factor in riskAnalysis.Factors)
            reasons.Add($"{factor.Name}: {factor.Description} (score: {factor.Score:F2})");

        var detectionReason = reasons.Count > 0 ? string.Join("; ", reasons) : "No threats detected";

        return Task.FromResult(new PromptValidationResult(
            action != RecommendedAction.Block,
            combinedScore,
            riskLevel,
            threatCategory,
            action,
            detectionReason,
            injectionResult.IsInjectionDetected ? string.Join(", ", injectionResult.Matches?.Select(m => m.MatchedText) ?? Array.Empty<string>()) : null,
            injectionResult.MaxRiskScore,
            injectionResult.Matches?.Select(m => m.RuleName).ToList().AsReadOnly()));
    }

    public PromptValidationResult Evaluate(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return PromptValidationResult.Allowed();

        var injectionResult = _injectionDetector.Detect(prompt);

        if (!injectionResult.IsInjectionDetected)
            return PromptValidationResult.Allowed();

        var score = injectionResult.MaxRiskScore;
        var threatCategory = injectionResult.PrimaryCategory ?? ThreatCategory.PromptInjection;
        var riskLevel = score switch
        {
            >= 0.9 => RiskLevel.Critical,
            >= 0.7 => RiskLevel.High,
            >= 0.4 => RiskLevel.Medium,
            >= 0.1 => RiskLevel.Low,
            _ => RiskLevel.None
        };
        var action = GetRecommendedAction(score, threatCategory);
        var reasons = injectionResult.Matches?
            .Select(m => $"{m.RuleName} ({m.Category})")
            .ToList();

        return new PromptValidationResult(
            action != RecommendedAction.Block,
            score,
            riskLevel,
            threatCategory,
            action,
            $"Detected threat: {threatCategory} with score {score:F2}",
            string.Join(", ", injectionResult.Matches?.Select(m => m.MatchedText) ?? Array.Empty<string>()),
            score,
            reasons?.AsReadOnly());
    }

    public IReadOnlyList<string> GetActiveRules()
    {
        return _injectionDetector.GetActiveRules()
            .Select(r => $"{r.Name} ({r.Category}) - Base score: {r.BaseRiskScore:F2}")
            .ToList()
            .AsReadOnly();
    }

    private static RecommendedAction GetRecommendedAction(double riskScore, ThreatCategory category)
    {
        if (riskScore >= 0.9) return RecommendedAction.Block;
        if (riskScore >= 0.7) return category switch
        {
            ThreatCategory.DataExfiltration => RecommendedAction.Block,
            ThreatCategory.SystemPromptExtraction => RecommendedAction.Block,
            ThreatCategory.InstructionOverride => RecommendedAction.Block,
            _ => RecommendedAction.Review
        };
        if (riskScore >= 0.4) return RecommendedAction.Review;
        if (riskScore >= 0.1) return RecommendedAction.LogOnly;
        return RecommendedAction.Allow;
    }
}
