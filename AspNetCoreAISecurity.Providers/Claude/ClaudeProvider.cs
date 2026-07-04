using System.Net.Http.Json;
using System.Text.Json.Serialization;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;

namespace AspNetCoreAISecurity.Providers.Claude;

public sealed class ClaudeProvider : ILlmProvider
{
    private readonly HttpClient _httpClient;
    private readonly string _apiKey;
    private readonly string _baseUrl;
    private readonly string _defaultModel;

    public ModelProvider Provider => ModelProvider.Claude;

    public ClaudeProvider(string apiKey, string? baseUrl = null, string? defaultModel = null)
    {
        _apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
        _baseUrl = baseUrl ?? "https://api.anthropic.com/v1";
        _defaultModel = defaultModel ?? "claude-3-opus-20240229";
        _httpClient = new HttpClient();
        _httpClient.DefaultRequestHeaders.Add("x-api-key", _apiKey);
        _httpClient.DefaultRequestHeaders.Add("anthropic-version", "2023-06-01");
    }

    public ClaudeProvider(HttpClient httpClient, string apiKey, string? baseUrl = null,
        string? defaultModel = null)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
        _baseUrl = baseUrl ?? "https://api.anthropic.com/v1";
        _defaultModel = defaultModel ?? "claude-3-opus-20240229";
        _httpClient.DefaultRequestHeaders.Add("x-api-key", _apiKey);
        _httpClient.DefaultRequestHeaders.Add("anthropic-version", "2023-06-01");
    }

    public async Task<LlmResponse> GenerateAsync(LlmRequest request, CancellationToken cancellationToken = default)
    {
        var startTime = DateTime.UtcNow;
        var model = request.Model ?? _defaultModel;

        try
        {
            var messageRequest = new MessageRequest
            {
                Model = model,
                System = request.SystemPrompt,
                Messages = new[]
                {
                    new MessageContent { Role = "user", Content = request.Prompt }
                },
                MaxTokens = request.MaxTokens,
                Temperature = request.Temperature
            };

            var response = await _httpClient.PostAsJsonAsync(
                $"{_baseUrl}/messages", messageRequest, cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                var errorBody = await response.Content.ReadAsStringAsync(cancellationToken);
                return new LlmResponse("", 0, 0, 0, model, ModelProvider.Claude,
                    (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false,
                    $"Claude API error {(int)response.StatusCode}: {errorBody}");
            }

            var result = await response.Content.ReadFromJsonAsync<MessageResponse>(
                cancellationToken: cancellationToken);

            if (result?.Content == null || result.Content.Length == 0)
            {
                return new LlmResponse("", 0, 0, 0, model, ModelProvider.Claude,
                    (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false, "No content returned");
            }

            var content = string.Join("", result.Content.Select(c => c.Text));

            return new LlmResponse(
                content,
                result.Usage?.InputTokens ?? 0,
                result.Usage?.OutputTokens ?? 0,
                (result.Usage?.InputTokens ?? 0) + (result.Usage?.OutputTokens ?? 0),
                result.Model ?? model,
                ModelProvider.Claude,
                (long)(DateTime.UtcNow - startTime).TotalMilliseconds,
                true);
        }
        catch (Exception ex)
        {
            return new LlmResponse("", 0, 0, 0, model, ModelProvider.Claude,
                (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false, ex.Message);
        }
    }

    public async Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var response = await _httpClient.GetAsync($"{_baseUrl}/models", cancellationToken);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public string GetModelName() => _defaultModel;

    private sealed class MessageRequest
    {
        [JsonPropertyName("model")]
        public string Model { get; set; } = string.Empty;

        [JsonPropertyName("system")]
        public string? System { get; set; }

        [JsonPropertyName("messages")]
        public MessageContent[] Messages { get; set; } = Array.Empty<MessageContent>();

        [JsonPropertyName("max_tokens")]
        public int MaxTokens { get; set; } = 4096;

        [JsonPropertyName("temperature")]
        public double Temperature { get; set; } = 0.7;
    }

    private sealed class MessageContent
    {
        [JsonPropertyName("role")]
        public string Role { get; set; } = string.Empty;

        [JsonPropertyName("content")]
        public string Content { get; set; } = string.Empty;
    }

    private sealed class MessageResponse
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("role")]
        public string Role { get; set; } = string.Empty;

        [JsonPropertyName("content")]
        public ContentBlock[] Content { get; set; } = Array.Empty<ContentBlock>();

        [JsonPropertyName("model")]
        public string? Model { get; set; }

        [JsonPropertyName("usage")]
        public UsageInfo? Usage { get; set; }
    }

    private sealed class ContentBlock
    {
        [JsonPropertyName("type")]
        public string Type { get; set; } = string.Empty;

        [JsonPropertyName("text")]
        public string Text { get; set; } = string.Empty;
    }

    private sealed class UsageInfo
    {
        [JsonPropertyName("input_tokens")]
        public int InputTokens { get; set; }

        [JsonPropertyName("output_tokens")]
        public int OutputTokens { get; set; }
    }
}
