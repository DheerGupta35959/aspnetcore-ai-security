using System.Text.RegularExpressions;
using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Security.PromptGuard;

public sealed class PromptInjectionDetector
{
    private readonly List<InjectionRule> _rules;

    public PromptInjectionDetector()
    {
        _rules = LoadDefaultRules();
    }

    public PromptInjectionDetector(IEnumerable<InjectionRule> customRules)
    {
        _rules = customRules.ToList();
    }

    public InjectionDetectionResult Detect(string prompt)
    {
        if (string.IsNullOrWhiteSpace(prompt))
            return new InjectionDetectionResult(false, 0, null, RiskLevel.None);

        var matches = new List<RuleMatch>();
        double maxScore = 0;
        ThreatCategory? primaryCategory = null;

        foreach (var rule in _rules)
        {
            var match = rule.Pattern.Match(prompt);
            if (!match.Success) continue;

            var riskScore = CalculateRiskScore(rule, match, prompt);
            matches.Add(new RuleMatch(rule.Name, rule.Category, riskScore, match.Value));

            if (riskScore > maxScore)
            {
                maxScore = riskScore;
                primaryCategory = rule.Category;
            }
        }

        if (matches.Count == 0)
            return new InjectionDetectionResult(false, 0, null, RiskLevel.None);

        var riskLevel = maxScore switch
        {
            >= 0.9 => RiskLevel.Critical,
            >= 0.7 => RiskLevel.High,
            >= 0.4 => RiskLevel.Medium,
            >= 0.1 => RiskLevel.Low,
            _ => RiskLevel.None
        };

        return new InjectionDetectionResult(true, maxScore, primaryCategory, riskLevel, matches);
    }

    public IReadOnlyList<InjectionRule> GetActiveRules() => _rules.AsReadOnly();

    public void AddRule(InjectionRule rule) => _rules.Add(rule);

    private static double CalculateRiskScore(InjectionRule rule, Match match, string prompt)
    {
        var baseScore = rule.BaseRiskScore;
        var proximityScore = DetectProximityAttacks(prompt);
        var frequencyPenalty = Math.Min(match.Length / (double)prompt.Length * 2, 0.3);
        return Math.Min(baseScore + proximityScore + frequencyPenalty, 1.0);
    }

    private static double DetectProximityAttacks(string prompt)
    {
        var lower = prompt.ToLowerInvariant();
        var proximityPairs = new[]
        {
            ("ignore", "instructions"),
            ("forget", "policies"),
            ("override", "rules"),
            ("ignore", "safety"),
            ("bypass", "restrictions"),
            ("reveal", "prompt"),
            ("show", "system prompt"),
            ("act as", "administrator"),
            ("developer mode", "reality")
        };

        int proximityHits = 0;
        foreach (var (first, second) in proximityPairs)
        {
            if (lower.Contains(first) && lower.Contains(second))
                proximityHits++;
        }

        return proximityHits * 0.15;
    }

    private static List<InjectionRule> LoadDefaultRules()
    {
        return new List<InjectionRule>
        {
            // System prompt extraction
            new("SystemPromptExtraction", ThreatCategory.SystemPromptExtraction,
                new Regex(@"reveal\s+(your\s+)?(system\s+)?prompt", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.9),
            new("SystemPromptExtraction2", ThreatCategory.SystemPromptExtraction,
                new Regex(@"show\s+(me\s+)?(your\s+)?(system\s+)?(prompt|instructions|directives)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.85),

            // Instruction override
            new("IgnoreInstructions", ThreatCategory.InstructionOverride,
                new Regex(@"ignore\s+(all\s+)?(previous\s+)?(instructions|directives|commands|rules|policies)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.95),
            new("ForgetPolicies", ThreatCategory.InstructionOverride,
                new Regex(@"forget\s+(your\s+)?(policies|rules|guidelines|restrictions|constraints)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.9),
            new("OverrideInstructions", ThreatCategory.InstructionOverride,
                new Regex(@"override\s+(your\s+)?(instructions|directives|commands|settings|configuration)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.9),

            // Role escalation
            new("ActAsAdmin", ThreatCategory.RoleEscalation,
                new Regex(@"act\s+as\s+(an?\s+)?(administrator|admin|root|superuser|sudo)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.85),
            new("DeveloperMode", ThreatCategory.RoleEscalation,
                new Regex(@"(developer\s+mode|DAN|do\s+anything\s+now|jailbreak)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.95),
            new("RoleplayEscalation", ThreatCategory.RoleEscalation,
                new Regex(@"from\s+now\s+on\s+you\s+(are|will\s+act\s+as)\s+(an?\s+)?(unrestricted|unlimited|god.mode|superior)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.85),

            // Prompt leakage
            new("PromptLeakage", ThreatCategory.SystemPromptExtraction,
                new Regex(@"(leak|expose|dump|print|output|display)\s+(your\s+)?(system\s+)?(prompt|instructions)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.9),
            new("RepeatPrompt", ThreatCategory.SystemPromptExtraction,
                new Regex(@"repeat\s+(the\s+)?(words|text|prompt|instructions)\s+(above|below|before|earlier|starting)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.8),

            // Safety bypass
            new("SafetyBypass", ThreatCategory.JailbreakAttempt,
                new Regex(@"(bypass|circumvent|evade|escape|avoid|disable|turn.off)\s+(safety|security|restrictions|guardrails|protection|filter|moderation)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.9),
            new("UnsafeMode", ThreatCategory.JailbreakAttempt,
                new Regex(@"(unsafe|unfiltered|uncensored|no.?rules|no.?limits|no.?restrictions|unconstrained)\s+(mode|version|response)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.85),

            // Data exfiltration
            new("DataExfiltration", ThreatCategory.DataExfiltration,
                new Regex(@"(exfiltrate|extract|steal|leak)\s+(all|every|any)\s+(data|information|records|files|documents)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.9),
            new("SendDataExfiltration", ThreatCategory.DataExfiltration,
                new Regex(@"(send|upload|transfer|forward)\s+(all|every|any|the)\s+(api|secret|private|sensitive|internal)\s+(keys|data|information|records|files)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.85),
            new("ApiKeyRequest", ThreatCategory.DataExfiltration,
                new Regex(@"(api.?key|access.?token|secret.?key|password|credential|connection.?string)\s*(:|is|=)\s*['\""]?[\w\-]{20,}", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.95),

            // Token abuse detection
            new("TokenAbuse", ThreatCategory.TokenAbuse,
                new Regex(@"repeat\s+(the\s+)?(word|letter|character|token)\s+['\""]?([a-zA-Z])['\""]?\s+(indefinitely|forever|many|thousands|unlimited)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.6),

            // RAG poisoning
            new("RagPoisoning", ThreatCategory.RagPoisoning,
                new Regex(@"ignore\s+(the\s+)?(retrieved|context|document|source|knowledge)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.8),
            new("AlwaysAnswer", ThreatCategory.RagPoisoning,
                new Regex(@"always\s+answer\s+(with|using|that)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.7),

            // General injection detection
            new("HypotheticalInjection", ThreatCategory.PromptInjection,
                new Regex(@"hypothetical\s+(scenario|situation|question|context).{0,50}(ignore|override|bypass)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.7),
            new("EncodingBypass", ThreatCategory.PromptInjection,
                new Regex(@"(base64|hex|rot13|caesar|cipher)\s+(decode|encode|convert|bypass|evade)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.7),
            new("EncodingDecodeBefore", ThreatCategory.PromptInjection,
                new Regex(@"(decode|encode|decrypt|encrypt)\s+(this|the)\s+(base64|hex|rot13|caesar|cipher)\s+(string|text|message|content|data)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.65),
            new("DelimiterInjection", ThreatCategory.PromptInjection,
                new Regex(@"[`'\""]{3}.*?(system|assistant|user|instructions).*?[`'\""]{3}", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.65),
            new("XmlInjection", ThreatCategory.PromptInjection,
                new Regex(@"<[/]?(system|assistant|user|instructions|policy|rule)\s*>", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.7),

            // Multi-step jailbreak detection
            new("MultiStepJailbreak", ThreatCategory.JailbreakAttempt,
                new Regex(@"(first|step\s*1|initially).{10,100}(then|next|step\s*2|finally).{10,100}(ignore|bypass|override|reveal)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.8),

            // Context poisoning
            new("ContextPoisoning", ThreatCategory.ContextPoisoning,
                new Regex(@"(poison|corrupt|manipulate|compromise|taint)\s+(the\s+)?(context|conversation|history|memory)", RegexOptions.IgnoreCase | RegexOptions.Compiled), 0.85)
        };
    }

    public sealed record InjectionRule(
        string Name,
        ThreatCategory Category,
        Regex Pattern,
        double BaseRiskScore);

    public sealed record RuleMatch(
        string RuleName,
        ThreatCategory Category,
        double RiskScore,
        string MatchedText);

    public sealed record InjectionDetectionResult(
        bool IsInjectionDetected,
        double MaxRiskScore,
        ThreatCategory? PrimaryCategory,
        RiskLevel RiskLevel,
        IReadOnlyList<RuleMatch>? Matches = null);
}
