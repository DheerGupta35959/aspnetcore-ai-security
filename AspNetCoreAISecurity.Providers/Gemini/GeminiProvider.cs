using System.Net.Http.Json;
using System.Text.Json.Serialization;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;

namespace AspNetCoreAISecurity.Providers.Gemini;

public sealed class GeminiProvider : ILlmProvider
{
    private readonly HttpClient _httpClient;
    private readonly string _apiKey;
    private readonly string _baseUrl;
    private readonly string _defaultModel;

    public ModelProvider Provider => ModelProvider.Gemini;

    public GeminiProvider(string apiKey, string? baseUrl = null, string? defaultModel = null)
    {
        _apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
        _baseUrl = baseUrl ?? "https://generativelanguage.googleapis.com/v1beta";
        _defaultModel = defaultModel ?? "gemini-pro";
        _httpClient = new HttpClient();
    }

    public GeminiProvider(HttpClient httpClient, string apiKey, string? baseUrl = null,
        string? defaultModel = null)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
        _baseUrl = baseUrl ?? "https://generativelanguage.googleapis.com/v1beta";
        _defaultModel = defaultModel ?? "gemini-pro";
    }

    public async Task<LlmResponse> GenerateAsync(LlmRequest request, CancellationToken cancellationToken = default)
    {
        var startTime = DateTime.UtcNow;
        var model = request.Model ?? _defaultModel;

        try
        {
            var genRequest = new GenerateContentRequest
            {
                Contents = new[]
                {
                    new Content
                    {
                        Role = "user",
                        Parts = new[]
                        {
                            new Part { Text = request.Prompt }
                        }
                    }
                },
                SystemInstruction = request.SystemPrompt != null ? new Content
                {
                    Role = "system",
                    Parts = new[] { new Part { Text = request.SystemPrompt } }
                } : null,
                GenerationConfig = new GenerationConfig
                {
                    Temperature = (float)request.Temperature,
                    MaxOutputTokens = request.MaxTokens
                }
            };

            var url = $"{_baseUrl}/models/{model}:generateContent?key={_apiKey}";
            var response = await _httpClient.PostAsJsonAsync(url, genRequest, cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                var errorBody = await response.Content.ReadAsStringAsync(cancellationToken);
                return new LlmResponse("", 0, 0, 0, model, ModelProvider.Gemini,
                    (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false,
                    $"Gemini error {(int)response.StatusCode}: {errorBody}");
            }

            var result = await response.Content.ReadFromJsonAsync<GenerateContentResponse>(
                cancellationToken: cancellationToken);

            var text = result?.Candidates?.FirstOrDefault()?.Content?.Parts?.FirstOrDefault()?.Text ?? "";

            return new LlmResponse(
                text,
                result?.UsageMetadata?.PromptTokenCount ?? 0,
                result?.UsageMetadata?.CandidatesTokenCount ?? 0,
                (result?.UsageMetadata?.PromptTokenCount ?? 0) + (result?.UsageMetadata?.CandidatesTokenCount ?? 0),
                model,
                ModelProvider.Gemini,
                (long)(DateTime.UtcNow - startTime).TotalMilliseconds,
                true);
        }
        catch (Exception ex)
        {
            return new LlmResponse("", 0, 0, 0, model, ModelProvider.Gemini,
                (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false, ex.Message);
        }
    }

    public async Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var url = $"{_baseUrl}/models?key={_apiKey}";
            var response = await _httpClient.GetAsync(url, cancellationToken);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public string GetModelName() => _defaultModel;

    private sealed class GenerateContentRequest
    {
        [JsonPropertyName("contents")]
        public Content[] Contents { get; set; } = Array.Empty<Content>();

        [JsonPropertyName("systemInstruction")]
        public Content? SystemInstruction { get; set; }

        [JsonPropertyName("generationConfig")]
        public GenerationConfig? GenerationConfig { get; set; }
    }

    private sealed class Content
    {
        [JsonPropertyName("role")]
        public string? Role { get; set; }

        [JsonPropertyName("parts")]
        public Part[] Parts { get; set; } = Array.Empty<Part>();
    }

    private sealed class Part
    {
        [JsonPropertyName("text")]
        public string Text { get; set; } = string.Empty;
    }

    private sealed class GenerationConfig
    {
        [JsonPropertyName("temperature")]
        public float Temperature { get; set; } = 0.7f;

        [JsonPropertyName("maxOutputTokens")]
        public int MaxOutputTokens { get; set; } = 4096;

        [JsonPropertyName("topP")]
        public float TopP { get; set; } = 0.95f;

        [JsonPropertyName("topK")]
        public int TopK { get; set; } = 40;
    }

    private sealed class GenerateContentResponse
    {
        [JsonPropertyName("candidates")]
        public Candidate[]? Candidates { get; set; }

        [JsonPropertyName("usageMetadata")]
        public UsageMetadata? UsageMetadata { get; set; }
    }

    private sealed class Candidate
    {
        [JsonPropertyName("content")]
        public Content? Content { get; set; }

        [JsonPropertyName("finishReason")]
        public string? FinishReason { get; set; }

        [JsonPropertyName("safetyRatings")]
        public SafetyRating[]? SafetyRatings { get; set; }
    }

    private sealed class SafetyRating
    {
        [JsonPropertyName("category")]
        public string Category { get; set; } = string.Empty;

        [JsonPropertyName("probability")]
        public string Probability { get; set; } = string.Empty;
    }

    private sealed class UsageMetadata
    {
        [JsonPropertyName("promptTokenCount")]
        public int PromptTokenCount { get; set; }

        [JsonPropertyName("candidatesTokenCount")]
        public int CandidatesTokenCount { get; set; }

        [JsonPropertyName("totalTokenCount")]
        public int TotalTokenCount { get; set; }
    }
}
