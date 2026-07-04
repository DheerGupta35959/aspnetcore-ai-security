using System.Net.Http.Json;
using System.Text.Json.Serialization;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;

namespace AspNetCoreAISecurity.Providers.AzureOpenAI;

public sealed class AzureOpenAIProvider : ILlmProvider
{
    private readonly HttpClient _httpClient;
    private readonly string _apiKey;
    private readonly string _endpoint;
    private readonly string _deploymentName;
    private readonly string _apiVersion;

    public ModelProvider Provider => ModelProvider.AzureOpenAI;

    public AzureOpenAIProvider(string endpoint, string apiKey, string deploymentName,
        string? apiVersion = null)
    {
        _endpoint = endpoint?.TrimEnd('/') ?? throw new ArgumentNullException(nameof(endpoint));
        _apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
        _deploymentName = deploymentName ?? throw new ArgumentNullException(nameof(deploymentName));
        _apiVersion = apiVersion ?? "2024-02-15-preview";
        _httpClient = new HttpClient();
        _httpClient.DefaultRequestHeaders.Add("api-key", _apiKey);
    }

    public AzureOpenAIProvider(HttpClient httpClient, string endpoint, string apiKey,
        string deploymentName, string? apiVersion = null)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _endpoint = endpoint?.TrimEnd('/') ?? throw new ArgumentNullException(nameof(endpoint));
        _apiKey = apiKey ?? throw new ArgumentNullException(nameof(apiKey));
        _deploymentName = deploymentName ?? throw new ArgumentNullException(nameof(deploymentName));
        _apiVersion = apiVersion ?? "2024-02-15-preview";
        _httpClient.DefaultRequestHeaders.Add("api-key", _apiKey);
    }

    public async Task<LlmResponse> GenerateAsync(LlmRequest request, CancellationToken cancellationToken = default)
    {
        var startTime = DateTime.UtcNow;
        var model = request.Model ?? _deploymentName;

        try
        {
            var chatRequest = new ChatCompletionRequest
            {
                Messages = new[]
                {
                    new ChatMessage { Role = "system", Content = request.SystemPrompt ?? "You are a helpful assistant." },
                    new ChatMessage { Role = "user", Content = request.Prompt }
                },
                Temperature = request.Temperature,
                MaxTokens = request.MaxTokens
            };

            var url = $"{_endpoint}/openai/deployments/{_deploymentName}/chat/completions?api-version={_apiVersion}";
            var response = await _httpClient.PostAsJsonAsync(url, chatRequest, cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                var errorBody = await response.Content.ReadAsStringAsync(cancellationToken);
                return new LlmResponse("", 0, 0, 0, model, ModelProvider.AzureOpenAI,
                    (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false,
                    $"Azure OpenAI error {(int)response.StatusCode}: {errorBody}");
            }

            var result = await response.Content.ReadFromJsonAsync<ChatCompletionResponse>(
                cancellationToken: cancellationToken);

            if (result?.Choices == null || result.Choices.Length == 0)
            {
                return new LlmResponse("", 0, 0, 0, model, ModelProvider.AzureOpenAI,
                    (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false, "No choices returned");
            }

            var content = result.Choices[0].Message?.Content ?? "";

            return new LlmResponse(
                content,
                result.Usage?.PromptTokens ?? 0,
                result.Usage?.CompletionTokens ?? 0,
                result.Usage?.TotalTokens ?? 0,
                result.Model ?? model,
                ModelProvider.AzureOpenAI,
                (long)(DateTime.UtcNow - startTime).TotalMilliseconds,
                true);
        }
        catch (Exception ex)
        {
            return new LlmResponse("", 0, 0, 0, model, ModelProvider.AzureOpenAI,
                (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false, ex.Message);
        }
    }

    public async Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var url = $"{_endpoint}/openai/deployments?api-version={_apiVersion}";
            var response = await _httpClient.GetAsync(url, cancellationToken);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public string GetModelName() => _deploymentName;

    private sealed class ChatCompletionRequest
    {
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
        public string? Model { get; set; }

        [JsonPropertyName("choices")]
        public Choice[] Choices { get; set; } = Array.Empty<Choice>();

        [JsonPropertyName("usage")]
        public UsageInfo? Usage { get; set; }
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
}
