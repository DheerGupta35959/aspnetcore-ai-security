using System.Net.Http.Json;
using System.Text.Json.Serialization;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;

namespace AspNetCoreAISecurity.Providers.Ollama;

public sealed class OllamaProvider : ILlmProvider
{
    private readonly HttpClient _httpClient;
    private readonly string _baseUrl;
    private readonly string _defaultModel;

    public ModelProvider Provider => ModelProvider.Ollama;

    public OllamaProvider(string? baseUrl = null, string? defaultModel = null)
    {
        _baseUrl = baseUrl ?? "http://localhost:11434";
        _defaultModel = defaultModel ?? "llama3.2";
        _httpClient = new HttpClient();
    }

    public OllamaProvider(HttpClient httpClient, string? baseUrl = null, string? defaultModel = null)
    {
        _httpClient = httpClient ?? throw new ArgumentNullException(nameof(httpClient));
        _baseUrl = baseUrl ?? "http://localhost:11434";
        _defaultModel = defaultModel ?? "llama3.2";
    }

    public async Task<LlmResponse> GenerateAsync(LlmRequest request, CancellationToken cancellationToken = default)
    {
        var startTime = DateTime.UtcNow;
        var model = request.Model ?? _defaultModel;

        try
        {
            var chatRequest = new ChatRequest
            {
                Model = model,
                Messages = new[]
                {
                    new ChatMessage { Role = "system", Content = request.SystemPrompt ?? "You are a helpful assistant." },
                    new ChatMessage { Role = "user", Content = request.Prompt }
                },
                Options = new ModelOptions
                {
                    Temperature = (float)request.Temperature,
                    NumPredict = request.MaxTokens
                },
                Stream = false
            };

            var response = await _httpClient.PostAsJsonAsync(
                $"{_baseUrl}/api/chat", chatRequest, cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                var errorBody = await response.Content.ReadAsStringAsync(cancellationToken);
                return new LlmResponse("", 0, 0, 0, model, ModelProvider.Ollama,
                    (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false,
                    $"Ollama error {(int)response.StatusCode}: {errorBody}");
            }

            var result = await response.Content.ReadFromJsonAsync<ChatResponse>(
                cancellationToken: cancellationToken);

            var content = result?.Message?.Content ?? "";
            var totalDuration = result?.TotalDuration ?? 0;

            // Ollama returns timing in nanoseconds, convert to milliseconds
            var latencyMs = totalDuration > 0 ? totalDuration / 1_000_000 : (long)(DateTime.UtcNow - startTime).TotalMilliseconds;

            return new LlmResponse(
                content,
                result?.PromptEvalCount ?? 0,
                result?.EvalCount ?? 0,
                (result?.PromptEvalCount ?? 0) + (result?.EvalCount ?? 0),
                result?.Model ?? model,
                ModelProvider.Ollama,
                latencyMs > 0 ? latencyMs : (long)(DateTime.UtcNow - startTime).TotalMilliseconds,
                true);
        }
        catch (Exception ex)
        {
            return new LlmResponse("", 0, 0, 0, model, ModelProvider.Ollama,
                (long)(DateTime.UtcNow - startTime).TotalMilliseconds, false, ex.Message);
        }
    }

    public async Task<bool> IsAvailableAsync(CancellationToken cancellationToken = default)
    {
        try
        {
            var response = await _httpClient.GetAsync($"{_baseUrl}/api/tags", cancellationToken);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public string GetModelName() => _defaultModel;

    private sealed class ChatRequest
    {
        [JsonPropertyName("model")]
        public string Model { get; set; } = string.Empty;

        [JsonPropertyName("messages")]
        public ChatMessage[] Messages { get; set; } = Array.Empty<ChatMessage>();

        [JsonPropertyName("options")]
        public ModelOptions? Options { get; set; }

        [JsonPropertyName("stream")]
        public bool Stream { get; set; } = false;
    }

    private sealed class ChatMessage
    {
        [JsonPropertyName("role")]
        public string Role { get; set; } = string.Empty;

        [JsonPropertyName("content")]
        public string Content { get; set; } = string.Empty;
    }

    private sealed class ModelOptions
    {
        [JsonPropertyName("temperature")]
        public float Temperature { get; set; } = 0.7f;

        [JsonPropertyName("num_predict")]
        public int NumPredict { get; set; } = 4096;

        [JsonPropertyName("top_p")]
        public float TopP { get; set; } = 0.9f;

        [JsonPropertyName("top_k")]
        public int TopK { get; set; } = 40;
    }

    private sealed class ChatResponse
    {
        [JsonPropertyName("model")]
        public string Model { get; set; } = string.Empty;

        [JsonPropertyName("created_at")]
        public string CreatedAt { get; set; } = string.Empty;

        [JsonPropertyName("message")]
        public ChatMessage? Message { get; set; }

        [JsonPropertyName("done")]
        public bool Done { get; set; }

        [JsonPropertyName("total_duration")]
        public long TotalDuration { get; set; }

        [JsonPropertyName("load_duration")]
        public long LoadDuration { get; set; }

        [JsonPropertyName("prompt_eval_count")]
        public int PromptEvalCount { get; set; }

        [JsonPropertyName("prompt_eval_duration")]
        public long PromptEvalDuration { get; set; }

        [JsonPropertyName("eval_count")]
        public int EvalCount { get; set; }

        [JsonPropertyName("eval_duration")]
        public long EvalDuration { get; set; }
    }
}
