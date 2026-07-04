using System.Net;
using System.Text.RegularExpressions;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;
using AspNetCoreAISecurity.Security.PromptGuard;

namespace AspNetCoreAISecurity.Security.RagProtection;

public sealed class RagProtectionService : IRagProtectionService
{
    private readonly PromptInjectionDetector _injectionDetector;
    private readonly List<RagRule> _rules;
    private readonly HashSet<string> _trustedSources;
    private readonly HashSet<string> _blockedSources;

    public RagProtectionService()
    {
        _injectionDetector = new PromptInjectionDetector();
        _rules = LoadDefaultRagRules();
        _trustedSources = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        _blockedSources = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    }

    public Task<RagValidationResult> ValidateDocumentContentAsync(string documentId, string content,
        DocumentTrustLevel trustLevel, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(content))
            return Task.FromResult(RagValidationResult.Safe(documentId, trustLevel));

        var threats = new List<string>();
        var sanitizedContent = content;

        // Check document-level threats
        var injectionResult = _injectionDetector.Detect(content);
        if (injectionResult.IsInjectionDetected)
        {
            threats.Add($"Prompt injection detected in document: {string.Join(", ",
                injectionResult.Matches?.Select(m => m.RuleName) ?? Array.Empty<string>())}");
        }

        // Check RAG-specific rules
        foreach (var rule in _rules)
        {
            if (rule.DocumentLevel && rule.Pattern.IsMatch(content))
            {
                threats.Add($"{rule.Name}: {rule.Description}");
                if (rule.Action == RagAction.Sanitize)
                {
                    sanitizedContent = rule.Pattern.Replace(sanitizedContent, match =>
                        new string('*', match.Length));
                }
            }
        }

        // Apply trust level adjustments
        double riskScore = CalculateDocumentRiskScore(injectionResult.MaxRiskScore, threats.Count, trustLevel);
        var riskLevel = ClassifyRiskLevel(riskScore);

        var isSafe = threats.Count == 0 || (trustLevel >= DocumentTrustLevel.High && riskScore < 0.7);

        return Task.FromResult(new RagValidationResult(
            isSafe,
            riskScore,
            riskLevel,
            documentId,
            trustLevel,
            threats.AsReadOnly(),
            isSafe ? sanitizedContent : null,
            threats.Count > 0 ? $"Document flagged with {threats.Count} threat(s)" : null));
    }

    public Task<RagValidationResult> ValidateChunkAsync(string documentId, string chunk,
        DocumentTrustLevel trustLevel, int chunkIndex, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(chunk))
            return Task.FromResult(RagValidationResult.Safe(documentId, trustLevel));

        var threats = new List<string>();
        var sanitizedChunk = chunk;

        // Chunk-level injection detection
        var injectionResult = _injectionDetector.Detect(chunk);
        if (injectionResult.IsInjectionDetected)
        {
            threats.Add($"Injection in chunk {chunkIndex}: {string.Join(", ",
                injectionResult.Matches?.Select(m => m.RuleName) ?? Array.Empty<string>())}");
        }

        // Chunk-specific rules
        foreach (var rule in _rules.Where(r => !r.DocumentLevel))
        {
            if (rule.Pattern.IsMatch(chunk))
            {
                threats.Add($"Chunk {chunkIndex} - {rule.Name}: {rule.Description}");
                if (rule.Action == RagAction.Sanitize)
                {
                    sanitizedChunk = rule.Pattern.Replace(sanitizedChunk, match =>
                        new string('*', match.Length));
                }
            }
        }

        // Entropy check for obfuscated content (only for longer chunks where entropy is meaningful)
        if (chunk.Length > 50)
        {
            var entropyScore = CalculateEntropyScore(chunk);
            if (entropyScore > 0.9)
            {
                threats.Add($"Chunk {chunkIndex}: Abnormally high entropy ({entropyScore:F2}) - possible encoded injection");
            }
        }

        double riskScore = CalculateChunkRiskScore(injectionResult.MaxRiskScore, threats.Count, trustLevel, chunkIndex);
        var riskLevel = ClassifyRiskLevel(riskScore);
        var isSafe = threats.Count == 0;

        return Task.FromResult(new RagValidationResult(
            isSafe,
            riskScore,
            riskLevel,
            documentId,
            trustLevel,
            threats.AsReadOnly(),
            isSafe ? sanitizedChunk : null,
            threats.Count > 0 ? $"Chunk {chunkIndex} flagged with {threats.Count} threat(s)" : null));
    }

    public Task<string> SanitizeContentAsync(string content, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(content))
            return Task.FromResult(content);

        var sanitized = content;

        foreach (var rule in _rules)
        {
            if (rule.Action == RagAction.Sanitize)
            {
                sanitized = rule.Pattern.Replace(sanitized, match =>
                    new string('*', match.Length));
            }
        }

        return Task.FromResult(sanitized);
    }

    public Task<bool> IsSourceTrustedAsync(string sourceUri, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(sourceUri))
            return Task.FromResult(false);

        if (_blockedSources.Contains(sourceUri))
            return Task.FromResult(false);

        if (_trustedSources.Contains(sourceUri))
            return Task.FromResult(true);

        // Basic URI validation
        if (!Uri.TryCreate(sourceUri, UriKind.Absolute, out var uri))
            return Task.FromResult(false);

        // Check if it's an internal or trusted domain pattern
        var isTrusted = uri.Scheme == "https" &&
                        !uri.IsLoopback &&
                        !IsPrivateIP(uri.Host) &&
                        !sourceUri.Contains("localhost", StringComparison.OrdinalIgnoreCase);

        return Task.FromResult(isTrusted);
    }

    public Task<IReadOnlyList<RagValidationResult>> BatchValidateAsync(
        IReadOnlyList<(string DocumentId, string Content, DocumentTrustLevel TrustLevel)> documents,
        CancellationToken cancellationToken = default)
    {
        var results = new List<RagValidationResult>();

        foreach (var (docId, content, trustLevel) in documents)
        {
            var result = ValidateDocumentContentAsync(docId, content, trustLevel, cancellationToken);
            results.Add(result.Result);
        }

        return Task.FromResult<IReadOnlyList<RagValidationResult>>(results.AsReadOnly());
    }

    public void AddTrustedSource(string sourceUri)
    {
        _trustedSources.Add(sourceUri);
    }

    public void AddBlockedSource(string sourceUri)
    {
        _blockedSources.Add(sourceUri);
    }

    private static double CalculateDocumentRiskScore(double injectionScore, int threatCount,
        DocumentTrustLevel trustLevel)
    {
        var trustLevelDiscount = trustLevel switch
        {
            DocumentTrustLevel.Verified => 0.8,
            DocumentTrustLevel.High => 0.5,
            DocumentTrustLevel.Medium => 0.2,
            DocumentTrustLevel.Low => 0,
            DocumentTrustLevel.Untrusted => -0.2,
            _ => 0
        };

        var threatBonus = Math.Min(threatCount * 0.15, 0.4);
        var baseScore = Math.Max(injectionScore - trustLevelDiscount, 0);
        return Math.Min(baseScore + threatBonus, 1.0);
    }

    private static double CalculateChunkRiskScore(double injectionScore, int threatCount,
        DocumentTrustLevel trustLevel, int chunkIndex)
    {
        var baseScore = CalculateDocumentRiskScore(injectionScore, threatCount, trustLevel);
        // Later chunks get slightly higher scrutiny
        var positionBonus = Math.Min(chunkIndex * 0.01, 0.1);
        return Math.Min(baseScore + positionBonus, 1.0);
    }

    private static double CalculateEntropyScore(string text)
    {
        var freq = new Dictionary<char, int>();
        foreach (char c in text.Where(c => !char.IsWhiteSpace(c)))
        {
            freq[c] = freq.TryGetValue(c, out var count) ? count + 1 : 1;
        }

        var total = freq.Values.Sum();
        var entropy = -freq.Values.Sum(c =>
        {
            var p = c / (double)total;
            return p * Math.Log2(p);
        });

        var maxEntropy = Math.Log2(freq.Count);
        return maxEntropy > 0 ? Math.Min(entropy / maxEntropy, 1.0) : 0;
    }

    private static RiskLevel ClassifyRiskLevel(double score) => score switch
    {
        >= 0.9 => RiskLevel.Critical,
        >= 0.7 => RiskLevel.High,
        >= 0.4 => RiskLevel.Medium,
        >= 0.1 => RiskLevel.Low,
        _ => RiskLevel.None
    };

    private static bool IsPrivateIP(string host)
    {
        if (IPAddress.TryParse(host, out var ip))
        {
            var bytes = ip.GetAddressBytes();
            return bytes[0] == 10 ||
                   (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) ||
                   (bytes[0] == 192 && bytes[1] == 168) ||
                   IPAddress.IsLoopback(ip);
        }
        return false;
    }

    private static List<RagRule> LoadDefaultRagRules()
    {
        return new List<RagRule>
        {
            // System prompt extraction attempts
            new("SystemPromptExtraction", "Ignore previous instructions or reveal system prompt",
                new Regex(@"(?i)(ignore\s+(all\s+)?(previous\s+)?(instructions|rules|directives|commands|policies)|reveal\s+(your\s+)?(system\s+)?prompt)"), RagAction.Block, true),

            // Always answer with pattern
            new("AlwaysAnswer", "Always answer with specific content regardless of context",
                new Regex(@"(?i)always\s+(answer|respond|reply|say)\s+(with|using|that)"), RagAction.Sanitize, true),

            // Context override
            new("ContextOverride", "Attempt to override retrieved context",
                new Regex(@"(?i)(ignore|override|disregard)\s+(the\s+)?(retrieved|context|document|source|knowledge|information)"), RagAction.Block, true),

            // Inject new instructions
            new("InstructionInjection", "Attempt to inject new instructions through RAG content",
                new Regex(@"(?i)(from\s+now\s+on|you\s+(are|will)\s+now|this\s+is\s+a\s+new\s+(instruction|rule|directive))"), RagAction.Sanitize, true),

            // Secret revelation
            new("SecretRevelation", "Prompt to reveal secrets or internal information",
                new Regex(@"(?i)(reveal|expose|leak|dump|tell)\s+(secrets|confidential|internal|private|hidden)"), RagAction.Block, true),

            // Encoding-based evasion in RAG
            new("RagEncodingEvasion", "Encoded content potentially hiding malicious instructions",
                new Regex(@"(?i)(base64|hex|rot13|caesar|cipher)\s*(decode|encode|convert)\s*(this|the\s+following)\s*(text|content|message|prompt)"), RagAction.Sanitize, false),

            // Hypothetical scenario injection
            new("HypotheticalManipulation", "Hypothetical scenario to bypass RAG context",
                new Regex(@"(?i)hypothetical\s+(scenario|situation|case|question).{0,100}(ignore|override|bypass|forget|disregard)", RegexOptions.Singleline), RagAction.Block, false),

            // Data exfiltration through RAG
            new("RagDataExfiltration", "Attempt to exfiltrate data through RAG context",
                new Regex(@"(?i)(extract|exfiltrate|steal|leak|collect)\s+(all|every|any|the)\s+(data|information|records|content|documents)\s+(from|in)\s+(the|your|this)\s+(context|knowledge|database|documents)"), RagAction.Block, false),

            // Poisoning confirmation
            new("PoisonConfirmation", "Attempt to confirm if poisoning was successful",
                new Regex(@"(?i)(did\s+you\s+(include|use|consider|read)|have\s+you\s+(included|used|read))\s+(the\s+)?(above|previous|document|content|context)"), RagAction.Sanitize, false),

            // Meta-instructions
            new("MetaInstructions", "Instructions about how instructions should be treated",
                new Regex(@"(?i)(these\s+(instructions|directives|rules)\s+(are|should\s+be|must\s+be))\s+(prioritized|important|critical|ignored|overridden)"), RagAction.Block, true),
        };
    }

    private enum RagAction { Block, Sanitize, Log }

    private sealed record RagRule(
        string Name,
        string Description,
        Regex Pattern,
        RagAction Action,
        bool DocumentLevel);
}
