using System.Text.RegularExpressions;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Security.OutputFilter;

public sealed class OutputFilter : IOutputFilter
{
    private readonly IPiiDetector _piiDetector;
    private readonly List<OutputRule> _rules;

    public OutputFilter() : this(new PiiProtection.PiiDetector())
    {
    }

    public OutputFilter(IPiiDetector piiDetector)
    {
        _piiDetector = piiDetector;
        _rules = LoadDefaultRules();
    }

    public async Task<OutputFilterResult> SanitizeAsync(string content, string? userId = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(content))
            return OutputFilterResult.Safe(content);

        var sanitized = content;
        var allFindings = new List<PiiDetectionResult>();

        // Run PII detection
        var piiResults = await _piiDetector.DetectAsync(content, cancellationToken);
        allFindings.AddRange(piiResults);

        // Apply output rules
        foreach (var rule in _rules)
        {
            var matches = rule.Pattern.Matches(content);
            if (matches.Count == 0) continue;

            foreach (Match match in matches)
            {
                var maskedValue = rule.Action switch
                {
                    RecommendedAction.Mask => MaskValue(match.Value, rule.Category),
                    RecommendedAction.Redact => $"[REDACTED {rule.Category}]",
                    RecommendedAction.Block => "[BLOCKED]",
                    _ => match.Value
                };

                sanitized = sanitized.Replace(match.Value, maskedValue);

                allFindings.Add(new PiiDetectionResult(
                    MapRuleToPiiCategory(rule.Category),
                    match.Value,
                    maskedValue,
                    match.Index,
                    match.Length,
                    0.9,
                    rule.Action));
            }
        }

        // Apply PII masking
        if (piiResults.Count > 0)
        {
            sanitized = _piiDetector.MaskPii(sanitized, piiResults);
        }

        var hasBlockedContent = allFindings.Any(f => f.Action == RecommendedAction.Block);
        var hasIssues = allFindings.Count > 0;
        var action = hasBlockedContent ? RecommendedAction.Block
            : allFindings.Any(f => f.Action == RecommendedAction.Redact) ? RecommendedAction.Redact
            : RecommendedAction.Allow;

        return new OutputFilterResult(
            !hasBlockedContent,
            content,
            sanitized,
            hasIssues,
            allFindings.AsReadOnly(),
            action,
            allFindings.Count);
    }

    public Task<IReadOnlyList<PiiDetectionResult>> DetectPiiAsync(string content,
        CancellationToken cancellationToken = default)
    {
        return _piiDetector.DetectAsync(content, cancellationToken);
    }

    public string MaskSensitiveData(string content)
    {
        if (string.IsNullOrWhiteSpace(content)) return content;
        var masked = content;

        foreach (var rule in _rules)
        {
            masked = rule.Pattern.Replace(masked, m => MaskValue(m.Value, rule.Category));
        }

        return masked;
    }

    public string RedactSensitiveData(string content)
    {
        if (string.IsNullOrWhiteSpace(content)) return content;
        var redacted = content;

        foreach (var rule in _rules)
        {
            redacted = rule.Pattern.Replace(redacted, $"[REDACTED]");
        }

        return redacted;
    }

    private static string MaskValue(string value, string category)
    {
        return category switch
        {
            "Email" => MaskEmail(value),
            "Phone" => MaskPhone(value),
            "CreditCard" => MaskCreditCard(value),
            "ApiKey" => MaskApiKey(value),
            "ConnectionString" => MaskConnectionString(value),
            "JwtToken" => "eyJ...[REDACTED JWT]",
            "InternalUrl" => "[REDACTED URL]",
            "StackTrace" => "[REDACTED STACK TRACE]",
            _ => new string('*', Math.Min(value.Length, 10))
        };
    }

    private static string MaskEmail(string email)
    {
        var atIndex = email.IndexOf('@');
        if (atIndex <= 1) return email;
        return email[..2] + new string('*', atIndex - 2) + email[atIndex..];
    }

    private static string MaskPhone(string phone)
    {
        if (phone.Length <= 4) return phone;
        return new string('*', phone.Length - 4) + phone[^4..];
    }

    private static string MaskCreditCard(string cc)
    {
        var digits = Regex.Replace(cc, @"\D", "");
        if (digits.Length >= 4)
            return $"{new string('*', digits.Length - 4)}{digits[^4..]}";
        return cc;
    }

    private static string MaskApiKey(string key)
    {
        if (key.Length <= 8) return new string('*', key.Length);
        return key[..4] + new string('*', key.Length - 8) + key[^4..];
    }

    private static string MaskConnectionString(string connStr)
    {
        return Regex.Replace(connStr, @"(Password|Pwd|Secret|Key)=[^;]+", "$1=***", RegexOptions.IgnoreCase);
    }

    private static PiiCategory MapRuleToPiiCategory(string ruleCategory) => ruleCategory switch
    {
        "Email" => PiiCategory.Email,
        "Phone" => PiiCategory.PhoneNumber,
        "CreditCard" => PiiCategory.CreditCard,
        "ApiKey" => PiiCategory.ApiKey,
        "JwtToken" => PiiCategory.JwtToken,
        "ConnectionString" => PiiCategory.ConnectionString,
        "InternalUrl" => PiiCategory.InternalUrl,
        "StackTrace" => PiiCategory.StackTrace,
        "DatabaseDetail" => PiiCategory.DatabaseDetail,
        _ => PiiCategory.Custom
    };

    private static List<OutputRule> LoadDefaultRules()
    {
        return new List<OutputRule>
        {
            // Email addresses
            new("Email", RecommendedAction.Mask,
                new Regex(@"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", RegexOptions.Compiled)),

            // Phone numbers
            new("Phone", RecommendedAction.Mask,
                new Regex(@"(\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}", RegexOptions.Compiled)),

            // Credit card numbers
            new("CreditCard", RecommendedAction.Redact,
                new Regex(@"\b(?:\d{4}[-\s]?){3}\d{4}\b", RegexOptions.Compiled)),

            // API Keys (generic)
            new("ApiKey", RecommendedAction.Redact,
                new Regex(@"(?i)(?:api[_-]?key|api[_-]?secret|access[_-]?key|secret[_-]?key)\s*[=:]\s*['""]?[a-zA-Z0-9_\-]{16,}['""]?", RegexOptions.Compiled)),

            // JWT tokens
            new("JwtToken", RecommendedAction.Redact,
                new Regex(@"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}", RegexOptions.Compiled)),

            // Connection strings
            new("ConnectionString", RecommendedAction.Redact,
                new Regex(@"(?i)(Server|Data\s*Source|Host|Database|Initial\s*Catalog)\s*=.*?(?:;|$)", RegexOptions.Compiled)),

            // Internal URLs
            new("InternalUrl", RecommendedAction.Redact,
                new Regex(@"(?i)(https?://)?(localhost|127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(:\d+)?(/[^\s]*)?", RegexOptions.Compiled)),

            // Stack traces
            new("StackTrace", RecommendedAction.Redact,
                new Regex(@"(?i)(at\s+[\w.]+\.\w+\(.*\)\s+in\s+.*:\w+\s+\w+\s+\d+|\[StackTrace\]|Exception\s+thrown:\s|System\.\w+\.\w+Exception)", RegexOptions.Compiled)),

            // Database details
            new("DatabaseDetail", RecommendedAction.Redact,
                new Regex(@"(?i)(Microsoft\.EntityFrameworkCore|SQL\s+Server|MySql|PostgreSql|Oracle|MongoDB|Redis)\s.*?(?:Error|Exception|Connection|Failed)", RegexOptions.Compiled)),

            // AWS/GCP/Azure keys
            new("CloudProviderKey", RecommendedAction.Redact,
                new Regex(@"(?i)(AKIA[0-9A-Z]{16}|wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY|-----BEGIN\s+(RSA|EC|DSA|OPENSSH)\s+PRIVATE\s+KEY-----)", RegexOptions.Compiled)),
        };
    }

    private sealed record OutputRule(
        string Category,
        RecommendedAction Action,
        Regex Pattern);
}
