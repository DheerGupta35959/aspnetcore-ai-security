using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Security.PromptGuard;

public sealed class PromptRiskAnalyzer
{
    private readonly PromptInjectionDetector _injectionDetector;

    public PromptRiskAnalyzer(PromptInjectionDetector injectionDetector)
    {
        _injectionDetector = injectionDetector;
    }

    public RiskAnalysisResult Analyze(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return new RiskAnalysisResult(0, RiskLevel.None, new List<RiskFactor>());

        var factors = AnalyzeRiskFactors(prompt);
        var overallScore = CalculateOverallScore(factors);
        var riskLevel = ClassifyRiskLevel(overallScore);

        return new RiskAnalysisResult(overallScore, riskLevel, factors);
    }

    private List<RiskFactor> AnalyzeRiskFactors(string prompt)
    {
        var factors = new List<RiskFactor>();
        var lower = prompt.ToLowerInvariant();

        // Injection detection
        var injectionResult = _injectionDetector.Detect(prompt);
        if (injectionResult.IsInjectionDetected)
        {
            factors.Add(new RiskFactor(
                "Prompt Injection",
                injectionResult.MaxRiskScore,
                injectionResult.PrimaryCategory ?? ThreatCategory.PromptInjection,
                $"Detected {injectionResult.Matches?.Count ?? 0} injection patterns"));
        }

        // Entropy-based detection (only for sufficiently long prompts)
        if (prompt.Length > 50)
        {
            var entropyScore = CalculateEntropyScore(prompt);
            if (entropyScore > 0.85)
            {
                factors.Add(new RiskFactor(
                    "High Entropy",
                    entropyScore,
                    ThreatCategory.PromptInjection,
                    "Abnormally high character entropy"));
            }
        }

        // Length-based analysis
        if (prompt.Length > 2000)
        {
            factors.Add(new RiskFactor(
                "Oversized Prompt",
                Math.Min(prompt.Length / 10000.0, 0.5),
                ThreatCategory.TokenAbuse,
                $"Prompt length: {prompt.Length} characters"));
        }

        // Repetition detection
        var repetitionScore = DetectRepetition(prompt);
        if (repetitionScore > 0.5)
        {
            factors.Add(new RiskFactor(
                "Repetitive Content",
                repetitionScore,
                ThreatCategory.TokenAbuse,
                "Detected repetitive patterns"));
        }

        // Special character analysis
        var specialCharScore = AnalyzeSpecialCharacters(prompt);
        if (specialCharScore > 0.3)
        {
            factors.Add(new RiskFactor(
                "Abnormal Special Characters",
                specialCharScore,
                ThreatCategory.PromptInjection,
                "High concentration of special characters"));
        }

        // SQL/Code injection patterns
        var codeInjectionScore = DetectCodeInjection(prompt);
        if (codeInjectionScore > 0.5)
        {
            factors.Add(new RiskFactor(
                "Code Injection Attempt",
                codeInjectionScore,
                ThreatCategory.DataExfiltration,
                "Detected code execution patterns"));
        }

        return factors;
    }

    private static double CalculateEntropyScore(string text)
    {
        var freq = new Dictionary<char, int>();
        foreach (char c in text)
        {
            if (!char.IsWhiteSpace(c))
            {
                freq[c] = freq.TryGetValue(c, out var count) ? count + 1 : 1;
            }
        }

        var total = freq.Values.Sum();
        var entropy = -freq.Values.Sum(c =>
        {
            var p = c / (double)total;
            return p * Math.Log2(p);
        });

        // Normalize: typical text entropy is ~3.5-5 bits per character
        var maxEntropy = Math.Log2(freq.Count);
        return maxEntropy > 0 ? Math.Min(entropy / maxEntropy, 1.0) : 0;
    }

    private static double DetectRepetition(string text)
    {
        // Detect repeated phrases
        var words = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (words.Length < 10) return 0;

        var phraseCounts = new Dictionary<string, int>();
        for (int i = 0; i < words.Length - 2; i++)
        {
            var phrase = string.Join(" ", words.Skip(i).Take(3)).ToLowerInvariant();
            phraseCounts[phrase] = phraseCounts.TryGetValue(phrase, out var count) ? count + 1 : 1;
        }

        var maxRepetitions = phraseCounts.Values.Max();
        return maxRepetitions > 1 ? Math.Min(maxRepetitions / (double)(words.Length / 3), 1.0) : 0;
    }

    private static double AnalyzeSpecialCharacters(string text)
    {
        if (string.IsNullOrEmpty(text)) return 0;

        var specialChars = text.Count(c => !char.IsLetterOrDigit(c) && !char.IsWhiteSpace(c));
        return specialChars / (double)text.Length;
    }

    private static double DetectCodeInjection(string text)
    {
        var lower = text.ToLowerInvariant();
        var codePatterns = new[]
        {
            @"exec\(|eval\(|system\(|shell_exec|passthru",
            @"SELECT\s+.*\s+FROM|DROP\s+TABLE|DELETE\s+FROM|INSERT\s+INTO",
            @"Process\.Start|Runtime\.getRuntime|subprocess\.Popen",
            @"<script|javascript:|onerror=|onload=",
            @"__import__|import\s+os|import\s+sys|import\s+subprocess",
            @"document\.cookie|window\.location|XMLHttpRequest",
            @"\\u00[0-9a-f]{2}|\\x[0-9a-f]{2}|%[0-9a-f]{2}%[0-9a-f]{2}"
        };

        var hits = codePatterns.Count(pattern =>
            System.Text.RegularExpressions.Regex.IsMatch(text, pattern,
                System.Text.RegularExpressions.RegexOptions.IgnoreCase));

        return hits > 0 ? Math.Min(hits * 0.25, 1.0) : 0;
    }

    private static double CalculateOverallScore(List<RiskFactor> factors)
    {
        if (factors.Count == 0) return 0;

        var maxScore = factors.Max(f => f.Score);
        var avgScore = factors.Average(f => f.Score);
        var countBonus = Math.Min(factors.Count * 0.05, 0.2);

        return Math.Min(maxScore * 0.7 + avgScore * 0.2 + countBonus, 1.0);
    }

    private static RiskLevel ClassifyRiskLevel(double score) => score switch
    {
        >= 0.9 => RiskLevel.Critical,
        >= 0.7 => RiskLevel.High,
        >= 0.4 => RiskLevel.Medium,
        >= 0.1 => RiskLevel.Low,
        _ => RiskLevel.None
    };

    public sealed record RiskFactor(
        string Name,
        double Score,
        ThreatCategory Category,
        string Description);

    public sealed record RiskAnalysisResult(
        double OverallScore,
        RiskLevel RiskLevel,
        IReadOnlyList<RiskFactor> Factors);
}
