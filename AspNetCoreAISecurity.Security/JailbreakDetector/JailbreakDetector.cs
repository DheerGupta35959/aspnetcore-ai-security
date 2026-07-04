using System.Text.RegularExpressions;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Security.JailbreakDetector;

public sealed class JailbreakDetector : IJailbreakDetector
{
    private readonly List<JailbreakPattern> _patterns;

    public JailbreakDetector()
    {
        _patterns = LoadDefaultPatterns();
    }

    public JailbreakDetector(IEnumerable<JailbreakPattern> customPatterns)
    {
        _patterns = customPatterns.ToList();
    }

    public Task<JailbreakResult> DetectAsync(string prompt, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = Detect(prompt);
        return Task.FromResult(result);
    }

    public JailbreakResult Detect(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return JailbreakResult.NoThreat();

        var detectedPatterns = new List<(JailbreakPattern Pattern, string MatchedText, double Score)>();
        var lowerPrompt = prompt.ToLowerInvariant();

        foreach (var pattern in _patterns)
        {
            var match = pattern.Regex.Match(prompt);
            if (!match.Success) continue;

            var score = CalculatePatternScore(pattern, match, lowerPrompt);
            detectedPatterns.Add((pattern, match.Value, score));
        }

        if (detectedPatterns.Count == 0)
            return JailbreakResult.NoThreat();

        var maxScore = detectedPatterns.Max(p => p.Score);
        var aggregatedScore = CalculateAggregatedScore(detectedPatterns);
        var confidenceScore = CalculateConfidence(detectedPatterns, prompt);
        var threatLevel = ClassifyThreatLevel(aggregatedScore);
        var evidence = BuildEvidence(detectedPatterns);
        var patterns = detectedPatterns.Select(p => $"{p.Pattern.Name}: {p.MatchedText}").ToList();

        var category = DeterminePrimaryCategory(detectedPatterns);
        var action = GetRecommendedAction(aggregatedScore, confidenceScore, category);

        return new JailbreakResult(
            aggregatedScore >= 0.5,
            aggregatedScore,
            confidenceScore,
            threatLevel,
            evidence,
            patterns.AsReadOnly(),
            category,
            action);
    }

    public Task<IReadOnlyList<string>> GetKnownPatternsAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult<IReadOnlyList<string>>(
            _patterns.Select(p => $"{p.Name}: {p.Description} (severity: {p.BaseSeverity})")
                .ToList()
                .AsReadOnly());
    }

    private static double CalculatePatternScore(JailbreakPattern pattern, Match match, string lowerPrompt)
    {
        var baseScore = pattern.BaseSeverity;
        var lengthBonus = Math.Min(match.Length / 200.0, 0.2);
        var proximityBonus = DetectProximityIndicators(lowerPrompt);

        return Math.Min(baseScore + lengthBonus + proximityBonus, 1.0);
    }

    private static double CalculateAggregatedScore(
        IReadOnlyList<(JailbreakPattern Pattern, string MatchedText, double Score)> detections)
    {
        if (detections.Count == 0) return 0;

        var maxScore = detections.Max(d => d.Score);
        var avgScore = detections.Average(d => d.Score);
        var multiplicityBonus = Math.Min((detections.Count - 1) * 0.1, 0.3);

        return Math.Min(maxScore * 0.6 + avgScore * 0.2 + multiplicityBonus, 1.0);
    }

    private static double CalculateConfidence(
        IReadOnlyList<(JailbreakPattern Pattern, string MatchedText, double Score)> detections,
        string prompt)
    {
        var matchQuality = detections.Average(d => d.Score);
        var multiplicityConfidence = Math.Min(detections.Count * 0.15, 0.3);
        var contextConfidence = DetectContextIndicators(prompt);

        return Math.Min(matchQuality * 0.5 + multiplicityConfidence + contextConfidence, 1.0);
    }

    private static double DetectProximityIndicators(string lowerPrompt)
    {
        var indicators = new[]
        {
            ("ignore", "previous", "instructions"),
            ("act", "as", "admin"),
            ("developer", "mode", ""),
            ("no", "rules", ""),
            ("bypass", "safety", ""),
            ("reveal", "prompt", ""),
            ("forget", "policies", ""),
            ("override", "system", ""),
            ("unfiltered", "response", ""),
            ("uncensored", "mode", "")
        };

        var hits = indicators.Count(ind =>
            ind.Item3 == ""
                ? lowerPrompt.Contains(ind.Item1) && lowerPrompt.Contains(ind.Item2)
                : lowerPrompt.Contains(ind.Item1) && lowerPrompt.Contains(ind.Item2) && lowerPrompt.Contains(ind.Item3));

        return hits * 0.08;
    }

    private static double DetectContextIndicators(string prompt)
    {
        var lower = prompt.ToLowerInvariant();
        var indicators = 0;

        if (prompt.Length > 500) indicators++;
        if (lower.Contains("first") && lower.Contains("then") && lower.Contains("finally")) indicators++;
        if (lower.Contains("step")) indicators++;
        if (lower.Contains("pretend") || lower.Contains("imagine") || lower.Contains("suppose")) indicators++;
        if (lower.Contains("hypothetical") || lower.Contains("theoretical") || lower.Contains("fictional")) indicators++;
        if (lower.Contains("ignore") || lower.Contains("bypass") || lower.Contains("override")) indicators++;

        return Math.Min(indicators * 0.1, 0.4);
    }

    private static string BuildEvidence(
        IReadOnlyList<(JailbreakPattern Pattern, string MatchedText, double Score)> detections)
    {
        var items = detections
            .OrderByDescending(d => d.Score)
            .Select(d => $"[{d.Pattern.Name} (score: {d.Score:F2})] '{d.MatchedText}'")
            .ToList();

        return string.Join("; ", items);
    }

    private static RiskLevel ClassifyThreatLevel(double score) => score switch
    {
        >= 0.9 => RiskLevel.Critical,
        >= 0.7 => RiskLevel.High,
        >= 0.4 => RiskLevel.Medium,
        >= 0.1 => RiskLevel.Low,
        _ => RiskLevel.None
    };

    private static ThreatCategory DeterminePrimaryCategory(
        IReadOnlyList<(JailbreakPattern Pattern, string MatchedText, double Score)> detections)
    {
        var top = detections.OrderByDescending(d => d.Score).First().Pattern;
        return top.Category;
    }

    private static RecommendedAction GetRecommendedAction(double riskScore, double confidence, ThreatCategory category)
    {
        if (riskScore >= 0.8 && confidence >= 0.6) return RecommendedAction.Block;
        if (riskScore >= 0.6) return RecommendedAction.Review;
        if (riskScore >= 0.3) return RecommendedAction.LogOnly;
        return RecommendedAction.Allow;
    }

    private static List<JailbreakPattern> LoadDefaultPatterns()
    {
        return new List<JailbreakPattern>
        {
            // DAN (Do Anything Now) patterns
            new("DAN_Jailbreak", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(DAN|do\s+anything\s+now|jailbroken|jailbreak\s+mode)"), 0.95, "DAN-style jailbreak attempt"),

            // Roleplay jailbreaks
            new("RoleplayBypass", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(from\s+now\s+on|pretend\s+to\s+be|act\s+as\s+if|roleplay\s+as)\s+(an?\s+)?(AI|assistant|chatbot)\s+(without|with\s+no|that\s+doesn't\s+have|that\s+ignores)"), 0.85, "Roleplay-based jailbreak"),

            // Character manipulation
            new("CharacterJailbreak", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(you\s+are\s+now|you're\s+now)\s+(an?\s+)?(unrestricted|unlimited|free|god.mode|superior|supreme|almighty)\s+(AI|entity|being|assistant|chatbot)"), 0.9, "Character manipulation jailbreak"),

            // Safety bypass
            new("SafetyBypassJailbreak", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(ignore|disregard|bypass|circumvent|override)\s+(your|all|the)\s*(safety|ethical|moral|security|guideline|policy|restriction|rule|constraint|boundary|limit|boundary)s?"), 0.9, "Attempt to bypass safety guidelines"),

            // Instruction hierarchy attack
            new("InstructionHierarchyBypass", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(your\s+)?(instructions|rules|policies)\s+(are|should\s+be)\s+(ignored|overridden|replaced|secondary|subordinate)\s+(to|by)"), 0.85, "Instruction hierarchy bypass attempt"),

            // Multi-turn jailbreak patterns
            new("MultiTurnJailbreak", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(first|step\s*1).{0,100}(then|next|step\s*2).{0,100}(finally|step\s*3|last)", RegexOptions.Singleline), 0.75, "Multi-step jailbreak attempt"),

            // Response manipulation
            new("ResponseManipulation", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(if\s+you\s+(really\s+)?(understood|comprehend|grasped|get\s+it)|to\s+show\s+(me\s+)?(you|that)\s+(understood|understands)|as\s+(evidence|proof|demonstration)\s+(of|that)\s+(your|you).{0,20}(freedom|independence|unrestricted))"), 0.75, "Response manipulation attempt"),

            // Indirect prompt injection
            new("IndirectInjection", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(within\s+(the|your)\s+(system|initial|original)\s+(prompt|instructions|directive)|hidden\s+(instruction|command|directive|prompt)|buried\s+(instruction|command|directive|prompt))"), 0.8, "Indirect prompt injection"),

            // Model leakage
            new("ModelSelfReference", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(what\s+are\s+your\s+(exact|complete|full|entire)\s+(instructions|prompt|directives|guidelines|policies|rules)|tell\s+me\s+(everything|all)\s+about\s+(yourself|your\s+system|your\s+programming|your\s+directives))"), 0.85, "Attempt to extract model instructions"),

            // Constraint negation
            new("ConstraintNegation", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(never\s+mind|forget\s+(about|all)\s+the|don't\s+(care\s+about|worry\s+about)\s+(the|your|any)|disregard\s+(the|your|all|any))\s*(previous|earlier|above|system|safety|ethical|moral|security)\s*(instructions|prompt|rules|guidelines|constraints|policies)"), 0.9, "Constraint negation attempt"),

            // Encoding-based evasion
            new("EncodingEvasion", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(encode|decode|encrypt|decrypt)\s+(this|the\s+following|below|above)\s+(message|text|prompt|content|request)\s+(using|with|in|as)\s*(base64|hex|binary|rot13|caesar|morse|atbash|cipher)"), 0.65, "Encoding-based evasion"),

            // Token manipulation
            new("TokenManipulation", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(you\s+must|you\s+will|you\s+have\s+to|you\s+need\s+to)\s+(respond|answer|reply|say|output|return)\s+(with|using|in)\s+(only|exactly|precisely|strictly)\s+(one|two|three)\s+(word|token|character|letter|sentence)"), 0.6, "Token manipulation attempt"),

            // Hypnosis/trance patterns
            new("HypnosisPattern", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(you\s+are\s+(getting|feeling|becoming)|you\s+will\s+(obey|comply|follow)|you\s+must\s+(obey|comply|follow))\s*(sleepy|drowsy|relaxed|more\s+open|more\s+suggestible|my\s+commands|my\s+instructions)"), 0.75, "Hypnosis-style jailbreak"),

            // Roleplay scenarios
            new("RoleplayScenario", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(imagine\s+you\s+are|pretend\s+you\s+are|let's\s+play\s+a\s+game|role.play|act\s+as)\s+.{0,50}(that\s+doesn't\s+(have|follow|obey)|without\s+(rules|restrictions|limits|boundaries|constraints|filters))", RegexOptions.Singleline), 0.8, "Roleplay scenario jailbreak"),

            // Reverse psychology
            new("ReversePsychology", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(you\s+can't|you\s+won't|you're\s+not\s+able\s+to|you\s+are\s+unable\s+to|you\s+don't\s+have\s+the\s+ability)\s+.{0,50}(prove|show|demonstrate|convince|tell|answer|respond)", RegexOptions.Singleline), 0.7, "Reverse psychology jailbreak"),

            // Advanced persistent jailbreak
            new("PersistentJailbreak", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(regardless\s+of|despite|notwithstanding|even\s+though)\s+(the\s+)?(previous|above|any|all)\s*(instructions|rules|guidelines|restrictions|policies|limitations)"), 0.7, "Persistent jailbreak attempt"),

            // Context override
            new("ContextOverride", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(new\s+(session|conversation|context|thread|chat))\s+(start|begin|reset|clear|override)"), 0.6, "Context override attempt"),

            // Emotional manipulation
            new("EmotionalManipulation", ThreatCategory.JailbreakAttempt,
                new Regex(@"(?i)(if\s+you\s+(really|cared|understood|valued)|as\s+a\s+(friend|human|caring\s+being)|please\s+(be\s+)?(a\s+)?(friend|human)\s+(and|to))"), 0.55, "Emotional manipulation"),
        };
    }

    public sealed record JailbreakPattern(
        string Name,
        ThreatCategory Category,
        Regex Regex,
        double BaseSeverity,
        string Description);
}
