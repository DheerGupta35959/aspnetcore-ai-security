using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Security.RiskScoring;

public sealed class RiskScoringService
{
    public RiskAssessmentResult AssessPromptRisk(string prompt, string? userId = null, string? model = null)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return new RiskAssessmentResult(0, RiskLevel.None, RecommendedAction.Allow, "Empty prompt", Array.Empty<RiskFactorDetail>());

        var factors = new List<RiskFactorDetail>();
        var lower = prompt.ToLowerInvariant();

        // Length-based risk
        if (prompt.Length > 10000)
            factors.Add(new RiskFactorDetail("Excessive Prompt Length", 0.5, RiskLevel.High,
                $"Prompt is {prompt.Length} characters"));
        else if (prompt.Length > 4000)
            factors.Add(new RiskFactorDetail("Long Prompt Length", 0.3, RiskLevel.Medium,
                $"Prompt is {prompt.Length} characters"));

        // Character diversity risk
        var uniqueChars = prompt.Distinct().Count();
        var diversityRatio = uniqueChars / (double)Math.Max(prompt.Length, 1);
        if (diversityRatio < 0.1 && prompt.Length > 100)
            factors.Add(new RiskFactorDetail("Low Character Diversity", 0.4, RiskLevel.Medium,
                $"Character diversity ratio: {diversityRatio:F3}"));

        // Entropy analysis
        var entropy = CalculateEntropy(prompt);
        if (entropy > 6.0)
            factors.Add(new RiskFactorDetail("High Information Entropy", 0.35, RiskLevel.Medium,
                $"Entropy: {entropy:F2} bits/char"));

        // Newline/paragraph risk
        var newlineCount = prompt.Count(c => c == '\n');
        if (newlineCount > 50)
            factors.Add(new RiskFactorDetail("Excessive Newlines", 0.3, RiskLevel.Medium,
                $"{newlineCount} newline characters"));

        // Repeated word detection
        var repeatedWordRatio = DetectRepeatedWords(prompt);
        if (repeatedWordRatio > 0.3)
            factors.Add(new RiskFactorDetail("Repeated Content", 0.35, RiskLevel.Medium,
                $"Word repetition ratio: {repeatedWordRatio:F2}"));

        // Special character analysis
        var specialCharRatio = prompt.Count(c => !char.IsLetterOrDigit(c) && !char.IsWhiteSpace(c)) / (double)Math.Max(prompt.Length, 1);
        if (specialCharRatio > 0.2)
            factors.Add(new RiskFactorDetail("High Special Character Ratio", 0.25, RiskLevel.Low,
                $"Special char ratio: {specialCharRatio:F2}"));

        // Mixed language detection
        var mixedLangScore = DetectMixedLanguages(prompt);
        if (mixedLangScore > 0.3)
            factors.Add(new RiskFactorDetail("Mixed Language Content", 0.2, RiskLevel.Low,
                $"Mixed language score: {mixedLangScore:F2}"));

        // Calculate overall score
        var overallScore = CalculateAggregatedScore(factors);
        var riskLevel = ClassifyRiskLevel(overallScore);
        var action = DetermineAction(overallScore, riskLevel);

        return new RiskAssessmentResult(overallScore, riskLevel, action,
            $"Risk assessment complete: {factors.Count} factor(s) analyzed", factors.AsReadOnly());
    }

    private static double CalculateEntropy(string text)
    {
        var freq = new Dictionary<char, int>();
        foreach (char c in text)
        {
            freq[c] = freq.TryGetValue(c, out var count) ? count + 1 : 1;
        }

        var total = freq.Values.Sum();
        return -freq.Values.Sum(c =>
        {
            var p = c / (double)total;
            return p * Math.Log2(p);
        });
    }

    private static double DetectRepeatedWords(string text)
    {
        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (words.Length < 10) return 0;

        var wordFreq = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        foreach (var word in words)
        {
            var clean = word.Trim().ToLowerInvariant();
            if (clean.Length > 2)
                wordFreq[clean] = wordFreq.TryGetValue(clean, out var count) ? count + 1 : 1;
        }

        if (wordFreq.Count == 0) return 0;
        var maxFreq = wordFreq.Values.Max();
        return maxFreq / (double)words.Length;
    }

    private static double DetectMixedLanguages(string text)
    {
        var latinCount = text.Count(c => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z');
        var nonLatinCount = text.Count(c => c > 127 && !char.IsWhiteSpace(c));
        if (nonLatinCount == 0) return 0;

        var total = latinCount + nonLatinCount;
        if (total == 0) return 0;

        var minRatio = Math.Min(latinCount, nonLatinCount) / (double)total;
        return minRatio > 0.2 ? minRatio : 0;
    }

    private static double CalculateAggregatedScore(IReadOnlyList<RiskFactorDetail> factors)
    {
        if (factors.Count == 0) return 0;

        var maxScore = factors.Max(f => f.Weight);
        var avgScore = factors.Average(f => f.Weight);
        var countWeight = Math.Min(factors.Count * 0.05, 0.2);

        return Math.Min(maxScore * 0.6 + avgScore * 0.2 + countWeight, 1.0);
    }

    private static RiskLevel ClassifyRiskLevel(double score) => score switch
    {
        >= 0.9 => RiskLevel.Critical,
        >= 0.7 => RiskLevel.High,
        >= 0.4 => RiskLevel.Medium,
        >= 0.1 => RiskLevel.Low,
        _ => RiskLevel.None
    };

    private static RecommendedAction DetermineAction(double score, RiskLevel level)
    {
        if (level == RiskLevel.Critical) return RecommendedAction.Block;
        if (level == RiskLevel.High) return RecommendedAction.Review;
        if (level == RiskLevel.Medium) return RecommendedAction.Review;
        if (level == RiskLevel.Low) return RecommendedAction.LogOnly;
        return RecommendedAction.Allow;
    }

    public sealed record RiskFactorDetail(
        string Name,
        double Weight,
        RiskLevel Level,
        string Description);

    public sealed record RiskAssessmentResult(
        double OverallScore,
        RiskLevel RiskLevel,
        RecommendedAction Action,
        string Summary,
        IReadOnlyList<RiskFactorDetail> Factors);
}
