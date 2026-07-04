using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public sealed record LlmRequest(
    string Prompt,
    string? SystemPrompt = null,
    double Temperature = 0.7,
    int MaxTokens = 4096,
    string? Model = null,
    string? UserId = null,
    string? CorrelationId = null,
    Dictionary<string, object>? Parameters = null);

public sealed record LlmResponse(
    string Content,
    int PromptTokens,
    int CompletionTokens,
    int TotalTokens,
    string Model,
    ModelProvider Provider,
    long LatencyMs,
    bool IsSuccessful,
    string? ErrorMessage = null,
    Dictionary<string, object>? Metadata = null);

public interface ILlmProvider
{
    ModelProvider Provider { get; }
    Task<LlmResponse> GenerateAsync(LlmRequest request, CancellationToken cancellationToken = default);
    Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default);
    string GetModelName();
}
