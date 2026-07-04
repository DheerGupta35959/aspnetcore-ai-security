using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface IPromptGuard
{
    Task<PromptValidationResult> ValidateAsync(string prompt, string? userId = null, CancellationToken cancellationToken = default);
    Task<PromptValidationResult> AnalyzeRiskAsync(string prompt, CancellationToken cancellationToken = default);
    PromptValidationResult Evaluate(string prompt);
    IReadOnlyList<string> GetActiveRules();
}
