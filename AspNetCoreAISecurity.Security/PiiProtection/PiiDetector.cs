using System.Text.RegularExpressions;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Security.PiiProtection;

public sealed class PiiDetector : IPiiDetector
{
    private readonly List<PiiPattern> _patterns;

    public PiiDetector()
    {
        _patterns = LoadDefaultPatterns();
    }

    public PiiDetector(IEnumerable<PiiPattern> customPatterns)
    {
        _patterns = customPatterns.ToList();
    }

    public Task<IReadOnlyList<PiiDetectionResult>> DetectAsync(string content,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(content))
            return Task.FromResult<IReadOnlyList<PiiDetectionResult>>(Array.Empty<PiiDetectionResult>());

        var results = new List<PiiDetectionResult>();
        var detectedRanges = new HashSet<(int Start, int Length)>();

        foreach (var pattern in _patterns)
        {
            var matches = pattern.Regex.Matches(content);
            foreach (Match match in matches)
            {
                // Skip overlapping detections
                if (detectedRanges.Any(r => Overlaps(r.Start, r.Length, match.Index, match.Length)))
                    continue;

                detectedRanges.Add((match.Index, match.Length));

                var confidenceScore = CalculateConfidence(pattern, match, content);
                if (confidenceScore < 0.3) continue; // Low confidence, skip

                results.Add(new PiiDetectionResult(
                    pattern.Category,
                    match.Value,
                    MaskValue(match.Value, pattern.Category),
                    match.Index,
                    match.Length,
                    confidenceScore,
                    pattern.Action));
            }
        }

        return Task.FromResult<IReadOnlyList<PiiDetectionResult>>(results.OrderBy(r => r.StartPosition).ToList().AsReadOnly());
    }

    public string MaskPii(string content, IReadOnlyList<PiiDetectionResult> detections)
    {
        if (string.IsNullOrWhiteSpace(content) || detections.Count == 0)
            return content;

        var masked = content;
        var offset = 0;
        // Sort by position ascending, then apply adjustments with offset tracking
        foreach (var detection in detections.OrderBy(d => d.StartPosition))
        {
            var adjustedStart = detection.StartPosition + offset;
            if (adjustedStart < 0 || adjustedStart >= masked.Length) continue;
            
            var actualLength = Math.Min(detection.Length, masked.Length - adjustedStart);
            if (actualLength <= 0) continue;

            var replacement = detection.MaskedValue ?? "";
            masked = masked.Remove(adjustedStart, actualLength)
                .Insert(adjustedStart, replacement);
            offset += replacement.Length - actualLength;
        }

        return masked;
    }

    public string RedactPii(string content, IReadOnlyList<PiiDetectionResult> detections)
    {
        if (string.IsNullOrWhiteSpace(content) || detections.Count == 0)
            return content;

        var redacted = content;
        var offset = 0;
        foreach (var detection in detections.OrderBy(d => d.StartPosition))
        {
            var adjustedStart = detection.StartPosition + offset;
            if (adjustedStart < 0 || adjustedStart >= redacted.Length) continue;

            var actualLength = Math.Min(detection.Length, redacted.Length - adjustedStart);
            if (actualLength <= 0) continue;

            var replacement = detection.Category switch
            {
                PiiCategory.Email => "[EMAIL]",
                PiiCategory.PhoneNumber => "[PHONE]",
                PiiCategory.CreditCard => "[CREDIT CARD]",
                PiiCategory.NationalId => "[NATIONAL ID]",
                PiiCategory.ApiKey => "[API KEY]",
                PiiCategory.Password => "[PASSWORD]",
                PiiCategory.ConnectionString => "[CONNECTION STRING]",
                _ => "[PII]"
            };
            redacted = redacted.Remove(adjustedStart, actualLength)
                .Insert(adjustedStart, replacement);
            offset += replacement.Length - actualLength;
        }

        return redacted;
    }

    public async Task<OutputFilterResult> AnalyzeAndFilterAsync(string content,
        CancellationToken cancellationToken = default)
    {
        var detections = await DetectAsync(content, cancellationToken);
        var masked = MaskPii(content, detections);
        var hasBlocked = detections.Any(d => d.Action == RecommendedAction.Block);

        return new OutputFilterResult(
            !hasBlocked,
            content,
            masked,
            detections.Count > 0,
            detections,
            detections.Any(d => d.Action == RecommendedAction.Redact) ? RecommendedAction.Redact
                : hasBlocked ? RecommendedAction.Block
                : RecommendedAction.Allow,
            detections.Count);
    }

    private static double CalculateConfidence(PiiPattern pattern, Match match, string fullContent)
    {
        var baseConfidence = pattern.BaseConfidence;

        // Context validation
        var contextBefore = fullContent[..Math.Max(0, match.Index)];
        var contextAfter = fullContent[Math.Min(fullContent.Length, match.Index + match.Length)..];

        // Validate email with common patterns
        if (pattern.Category == PiiCategory.Email)
        {
            if (contextBefore.Contains("email") || contextBefore.Contains("mail") || contextBefore.Contains("@"))
                baseConfidence = Math.Min(baseConfidence + 0.1, 1.0);
            if (Regex.IsMatch(match.Value, @"\.(com|org|net|edu|gov|io)$", RegexOptions.IgnoreCase))
                baseConfidence = Math.Min(baseConfidence + 0.05, 1.0);
        }

        // Validate phone numbers with context
        if (pattern.Category == PiiCategory.PhoneNumber)
        {
            if (contextBefore.Contains("phone") || contextBefore.Contains("tel") || contextBefore.Contains("call"))
                baseConfidence = Math.Min(baseConfidence + 0.1, 1.0);
        }

        // Validate credit cards with Luhn check
        if (pattern.Category == PiiCategory.CreditCard)
        {
            var digits = Regex.Replace(match.Value, @"\D", "");
            if (IsValidLuhn(digits))
                baseConfidence = Math.Min(baseConfidence + 0.15, 1.0);
            else
                baseConfidence = Math.Max(baseConfidence - 0.3, 0);
        }

        return Math.Clamp(baseConfidence, 0, 1);
    }

    private static bool IsValidLuhn(string digits)
    {
        if (digits.Length < 13 || digits.Length > 19) return false;
        if (!digits.All(char.IsDigit)) return false;

        var sum = 0;
        var alternate = false;
        for (var i = digits.Length - 1; i >= 0; i--)
        {
            var digit = digits[i] - '0';
            if (alternate)
            {
                digit *= 2;
                if (digit > 9) digit -= 9;
            }
            sum += digit;
            alternate = !alternate;
        }
        return sum % 10 == 0;
    }

    private static string MaskValue(string value, PiiCategory category)
    {
        return category switch
        {
            PiiCategory.Email => MaskEmail(value),
            PiiCategory.PhoneNumber => MaskPhone(value),
            PiiCategory.CreditCard => MaskCreditCard(value),
            PiiCategory.NationalId => MaskNationalId(value),
            PiiCategory.ApiKey => MaskApiKey(value),
            PiiCategory.Password => "********",
            PiiCategory.JwtToken => "eyJ...[REDACTED]",
            PiiCategory.ConnectionString => MaskConnectionString(value),
            PiiCategory.Name => value.Length > 2 ? $"{value[0]}{new string('*', value.Length - 1)}" : "**",
            PiiCategory.Address => value.Length > 5 ? $"{value[..3]}{new string('*', value.Length - 3)}" : "*****",
            _ => new string('*', Math.Min(value.Length, 12))
        };
    }

    private static string MaskEmail(string email)
    {
        var atIndex = email.IndexOf('@');
        if (atIndex <= 1) return email;
        var localPart = email[..atIndex];
        var domain = email[atIndex..];
        return $"{localPart[0]}{new string('*', localPart.Length - 1)}{domain}";
    }

    private static string MaskPhone(string phone)
    {
        var digits = Regex.Replace(phone, @"\D", "");
        if (digits.Length <= 4) return phone;
        var masked = new string('*', digits.Length - 4) + digits[^4..];
        // Preserve formatting characters
        var result = phone;
        foreach (char c in phone.Where(c => !char.IsDigit(c)))
        {
            var idx = result.IndexOf(c);
            if (idx >= 0)
                masked = masked[..idx] + c + masked[(idx + 1)..];
        }
        return masked;
    }

    private static string MaskCreditCard(string cc)
    {
        var digits = Regex.Replace(cc, @"\D", "");
        if (digits.Length < 4) return cc;
        var last4 = digits[^4..];
        var masked = $"{new string('*', digits.Length - 4)}{last4}";
        // Re-insert separators
        var result = cc;
        var maskedIdx = 0;
        foreach (char c in cc)
        {
            if (!char.IsDigit(c))
                masked = masked[..maskedIdx] + c + masked[maskedIdx..];
            else
                maskedIdx++;
        }
        return masked;
    }

    private static string MaskNationalId(string id)
    {
        if (id.Length <= 4) return id;
        return new string('*', id.Length - 4) + id[^4..];
    }

    private static string MaskApiKey(string key)
    {
        if (key.Length <= 8) return new string('*', key.Length);
        return key[..4] + new string('*', key.Length - 8) + key[^4..];
    }

    private static string MaskConnectionString(string connStr)
    {
        return Regex.Replace(connStr, @"(Password|Pwd|Secret|Key|Token)=([^;]+)", "$1=***",
            RegexOptions.IgnoreCase);
    }

    private static bool Overlaps(int start1, int length1, int start2, int length2)
    {
        return start1 < start2 + length2 && start2 < start1 + length1;
    }

    private static List<PiiPattern> LoadDefaultPatterns()
    {
        return new List<PiiPattern>
        {
            // Email addresses
            new(PiiCategory.Email, RecommendedAction.Mask,
                new Regex(@"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", RegexOptions.Compiled), 0.9),

            // Phone numbers (international, US, various formats)
            new(PiiCategory.PhoneNumber, RecommendedAction.Mask,
                new Regex(@"(?:\+?1[-.\s]?)?\(?[2-9]\d{2}\)?[-.\s]?\d{3}[-.\s]?\d{4}", RegexOptions.Compiled), 0.85),

            // Credit cards
            new(PiiCategory.CreditCard, RecommendedAction.Redact,
                new Regex(@"\b(?:\d{4}[-\s]?){3}\d{4}\b", RegexOptions.Compiled), 0.8),

            // SSN (US)
            new(PiiCategory.NationalId, RecommendedAction.Redact,
                new Regex(@"\b\d{3}-\d{2}-\d{4}\b", RegexOptions.Compiled), 0.9),

            // National IDs (generic patterns)
            new(PiiCategory.NationalId, RecommendedAction.Redact,
                new Regex(@"(?i)\b(?:SSN|Social\s+Security|National\s+ID|Passport|Driver[-\s]?License)[:\s]*\d{4,}", RegexOptions.Compiled), 0.85),

            // API Keys
            new(PiiCategory.ApiKey, RecommendedAction.Redact,
                new Regex(@"(?i)(?:api[_-]?key|api[_-]?secret|secret[_-]?key|access[_-]?key|auth[_-]?token|bearer)\s*[=:]\s*['""]?\s*[a-zA-Z0-9_\-=+/]{16,}\s*['""]?", RegexOptions.Compiled), 0.85),

            // Passwords
            new(PiiCategory.Password, RecommendedAction.Redact,
                new Regex(@"(?i)(?:password|pwd|passwd|secret)\s*[=:]\s*['""]?\S{4,}['""]?", RegexOptions.Compiled), 0.85),

            // JWT tokens
            new(PiiCategory.JwtToken, RecommendedAction.Redact,
                new Regex(@"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}", RegexOptions.Compiled), 0.9),

            // Connection strings
            new(PiiCategory.ConnectionString, RecommendedAction.Redact,
                new Regex(@"(?i)(?:Server|Data\s*Source|Host|Database|Initial\s*Catalog|User\s*Id|Password)\s*=.*?(?:;|$)", RegexOptions.Compiled), 0.8),

            // AWS Access Keys
            new(PiiCategory.ApiKey, RecommendedAction.Redact,
                new Regex(@"(?:AKIA|ASIA)[0-9A-Z]{16}", RegexOptions.Compiled), 0.95),

            // Private keys
            new(PiiCategory.ApiKey, RecommendedAction.Redact,
                new Regex(@"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PRIVATE)\s+KEY-----", RegexOptions.Compiled), 0.95),

            // GitHub tokens
            new(PiiCategory.ApiKey, RecommendedAction.Redact,
                new Regex(@"gh[pousr]_[A-Za-z0-9_]{36,}", RegexOptions.Compiled), 0.95),

            // Slack tokens
            new(PiiCategory.ApiKey, RecommendedAction.Redact,
                new Regex(@"xox[bapr]-\d{10,13}-\d{10,13}-\d{10,13}-[a-zA-Z0-9]{24,}", RegexOptions.Compiled), 0.9),

            // Internal URLs with credentials
            new(PiiCategory.InternalUrl, RecommendedAction.Redact,
                new Regex(@"(?i)(https?://)[^:]+:[^@]+@", RegexOptions.Compiled), 0.85),

            // Stack trace indicators
            new(PiiCategory.StackTrace, RecommendedAction.Redact,
                new Regex(@"(?i)(at\s+\S+\.\S+\(.*\)\s+in\s+\S+:\w+\s+\w+\s+\d+|Exception\s+thrown:|\[StackTrace\]|System\.\w+\.\w+Exception)", RegexOptions.Compiled), 0.8),

            // Azure keys
            new(PiiCategory.ApiKey, RecommendedAction.Redact,
                new Regex(@"(?i)(AccountKey|AccountName|SharedAccessKey|SharedKey)=[a-zA-Z0-9+/=]{40,}", RegexOptions.Compiled), 0.9),
        };
    }

    public sealed record PiiPattern(
        PiiCategory Category,
        RecommendedAction Action,
        Regex Regex,
        double BaseConfidence);
}
