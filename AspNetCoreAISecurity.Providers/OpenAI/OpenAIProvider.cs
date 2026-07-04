using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;

namespace AspNetCoreAISecurity.Providers.OpenAI;

public sealed class OpenAIProvider : ILlmProvider
{
    private readonly HttpClient _httpClient;
    private readonly string _apiKey;
    private readonly string _baseUrl;
    private readonly string _defaultModel;

    public ModelProvider Provider => ModelProvider.OpenAI;

    public OpenAIProvider(string apiKey, string? baseUrl = null, string? defaultModel = null)
    {
        _apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
        _baseUrl = baseUrl ?? "https://api.openai.com/v1";
        _defaultModel = defaultModel ?? "gpt-4o";
        _httpClient = new HttpClient();
        _httpClient.DefaultRequestHeaders.Add("Authorization", $"Bearer {_apiKey}");
    }

    public OpenAIProvider(HttpClient httpClient, string apiKey, string? baseUrl = null, string? defaultModel = null)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
        _baseUrl = baseUrl ?? "https://api.openai.com/v1";
        _defaultModel = defaultModel ?? "gpt-4o";
        _httpClient.DefaultRequestHeaders.Add("Authorization", $"Bearer {_apiKey}");
    }

    public async Task<LlmResponse> GenerateAsync(LlmRequest request, CancellationToken cancellationToken = default)
    {
        var startTime = DateTime.UtcNow;
        var model = request.Model ?? _defaultModel;

        try
        {
            var chatRequest = new ChatCompletionRequest
            {
                Model = model,
                Messages = new[]
                {
                    new ChatMessage { Role = "system", Content = request.SystemPrompt ?? "You are a helpful assistant." },
                    new ChatMessage { Role = "user", Content = request.Prompt }
                },
                Temperature = request.Temperature,
                MaxTokens = request.MaxTokens
            };

            var response = await _httpClient.PostAsJsonAsync(
                $"{_baseUrl}/chat/completions", chatRequest, cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                var errorBody = await response.Content.ReadAsStringAsync(cancellationToken);
                return new LlmResponse("", 0, 0, 0, model, ModelProvider.OpenAI,
                    (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false,
                    $"API error {(int)response.StatusCode}: {errorBody}");
            }

            var result = await response.Content.ReadFromJsonAsync<ChatCompletionResponse>(
                cancellationToken: cancellationToken);

            if (result?.Choices == null || result.Choices.Length == 0)
            {
                return new LlmResponse("", 0, 0, 0, model, ModelProvider.OpenAI,
                    (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false, "No choices returned");
            }

            var content = result.Choices[0].Message?.Content ?? "";
            var usage = result.Usage;

            return new LlmResponse(
                content,
                usage?.PromptTokens ?? 0,
                usage?.CompletionTokens ?? 0,
                usage?.TotalTokens ?? 0,
                model,
                ModelProvider.OpenAI,
                (long)(DateTime.UtcNow - startTime).TotalMilliseconds,
                true);
        }
        catch (Exception ex)
        {
            return new LlmResponse("", 0, 0, 0, model, ModelProvider.OpenAI,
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

    private sealed class ChatCompletionRequest
    {
        [JsonPropertyName("model")]
        public string Model { get; set; } = string.Empty;

        [JsonPropertyName("messages")]
        public ChatMessage[] Messages { get; set; } = Array.Empty<ChatMessage>();

        [JsonPropertyName("temperature")]
        public double Temperature { get; set; } = 0.7;

        [JsonPropertyName("max_tokens")]
        public int MaxTokens { get; set; } = 4096;
    }

    private sealed class ChatMessage
    {
        [JsonPropertyName("role")]
        public string Role { get; set; } = string.Empty;

        [JsonPropertyName("content")]
        public string Content { get; set; } = string.Empty;
    }

    private sealed class ChatCompletionResponse
    {
        [JsonPropertyName("id")]
        public string Id { get; set; } = string.Empty;

        [JsonPropertyName("object")]
        public string Object { get; set; } = string.Empty;

        [JsonPropertyName("created")]
        public long Created { get; set; }

        [JsonPropertyName("model")]
        public string Model { get; set; } = string.Empty;

        [JsonPropertyName("choices")]
        public Choice[] Choices { get; set; } = Array.Empty<Choice>();

        [JsonPropertyName("usage")]
        public UsageInfo? Usage { get; set; }

        [JsonPropertyName("error")]
        public ApiError? Error { get; set; }
    }

    private sealed class Choice
    {
        [JsonPropertyName("index")]
        public int Index { get; set; }

        [JsonPropertyName("message")]
        public ChatMessage? Message { get; set; }

        [JsonPropertyName("finish_reason")]
        public string? FinishReason { get; set; }
    }

    private sealed class UsageInfo
    {
        [JsonPropertyName("prompt_tokens")]
        public int PromptTokens { get; set; }

        [JsonPropertyName("completion_tokens")]
        public int CompletionTokens { get; set; }

        [JsonPropertyName("total_tokens")]
        public int TotalTokens { get; set; }
    }

    private sealed class ApiError
    {
        [JsonPropertyName("message")]
        public string Message { get; set; } = string.Empty;

        [JsonPropertyName("type")]
        public string? Type { get; set; }

        [JsonPropertyName("code")]
        public string? Code { get; set; }
    }
}
