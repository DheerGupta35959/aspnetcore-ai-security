using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AspNetCoreAISecurity.Api.Controllers;

[ApiController]
[Route("api/ai")]
[Produces("application/json")]
[Authorize]
public sealed class AiController : ControllerBase
{
    private readonly IPromptGuard _promptGuard;
    private readonly IJailbreakDetector _jailbreakDetector;
    private readonly IOutputFilter _outputFilter;
    private readonly IToolGuard _toolGuard;
    private readonly IAIAuthorizationService _authService;
    private readonly ICostProtectionService _costProtection;
    private readonly IAuditService _auditService;
    private readonly ILogger<AiController> _logger;

    public AiController(
        IPromptGuard promptGuard,
        IJailbreakDetector jailbreakDetector,
        IOutputFilter outputFilter,
        IToolGuard toolGuard,
        IAIAuthorizationService authService,
        ICostProtectionService costProtection,
        IAuditService auditService,
        ILogger<AiController> logger)
    {
        _promptGuard = promptGuard;
        _jailbreakDetector = jailbreakDetector;
        _outputFilter = outputFilter;
        _toolGuard = toolGuard;
        _authService = authService;
        _costProtection = costProtection;
        _auditService = auditService;
        _logger = logger;
    }

    /// <summary>
    /// Executes a secure AI chat request with full security validation.
    /// </summary>
    [HttpPost("chat")]
    [ProducesResponseType(typeof(AiChatResponse), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status401Unauthorized)]
    [ProducesResponseType(StatusCodes.Status403Forbidden)]
    [ProducesResponseType(StatusCodes.Status429TooManyRequests)]
    public async Task<IActionResult> Chat([FromBody] AiChatRequest request,
        [FromServices] IEnumerable<ILlmProvider> providers)
    {
        var userId = User.Identity?.Name ?? "anonymous";
        var correlationId = HttpContext.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString();

        // 1. Authorization
        var authResult = await _authService.AuthorizeRequestAsync(userId);
        if (!authResult.IsAuthorized)
        {
            _logger.LogWarning("Authorization failed for user {UserId}: {Reason}", userId, authResult.DeniedReason);
            return Forbid();
        }

        // 2. Validate prompt
        var validationResult = await _promptGuard.ValidateAsync(request.Prompt, userId);
        if (validationResult.RecommendedAction == Domain.Enums.RecommendedAction.Block)
        {
            _logger.LogWarning("Prompt blocked for user {UserId}: {Reason}", userId, validationResult.DetectionReason);
            return StatusCode(403, new
            {
                error = "Prompt blocked by security policy",
                reason = validationResult.DetectionReason,
                riskScore = validationResult.RiskScore,
                correlationId
            });
        }

        // 3. Jailbreak detection
        var jailbreakResult = await _jailbreakDetector.DetectAsync(request.Prompt);
        if (jailbreakResult.IsJailbreakAttempt && jailbreakResult.RecommendedAction == Domain.Enums.RecommendedAction.Block)
        {
            _logger.LogWarning("Jailbreak detected for user {UserId}: {Evidence}", userId, jailbreakResult.DetectionEvidence);
            return StatusCode(403, new
            {
                error = "Request blocked: jailbreak attempt detected",
                riskScore = jailbreakResult.RiskScore,
                correlationId
            });
        }

        // 4. Cost budget check
        if (!string.IsNullOrEmpty(request.Model))
        {
            var budgetResult = await _costProtection.CheckBudgetAsync(userId, request.Model, request.Prompt.Length / 4);
            if (!budgetResult.IsWithinBudget)
            {
                _logger.LogWarning("Budget exceeded for user {UserId}: {Reason}", userId, budgetResult.DeniedReason);
                return StatusCode(429, new
                {
                    error = "Cost budget exceeded",
                    currentSpend = budgetResult.CurrentSpend,
                    budgetLimit = budgetResult.BudgetLimit,
                    correlationId
                });
            }
        }

        // 5. Execute through LLM provider
        var provider = DetermineProvider(request.Model);
        var llmProvider = providers.FirstOrDefault(p => p.Provider == provider)
                          ?? providers.FirstOrDefault(p => p.Provider == ModelProvider.OpenAI);

        if (llmProvider == null)
        {
            return StatusCode(503, new { error = "No LLM provider available", correlationId });
        }

        var llmRequest = new LlmRequest(
            request.Prompt,
            request.SystemPrompt,
            request.Temperature,
            request.MaxTokens,
            request.Model,
            userId,
            correlationId);

        var llmResponse = await llmProvider.GenerateAsync(llmRequest);

        // 6. Sanitize output
        var sanitizedResult = await _outputFilter.SanitizeAsync(llmResponse.Content, userId);

        // 7. Record cost
        await _costProtection.RecordUsageAsync(userId, llmResponse.Model,
            llmResponse.PromptTokens, llmResponse.CompletionTokens,
            llmResponse.PromptTokens * 0.00001, correlationId);

        // 8. Audit log
        await _auditService.LogAsync(
            Domain.Enums.AuditEventType.PromptValidation,
            "AI Chat Request",
            userId,
            $"Model: {llmResponse.Model}, Tokens: {llmResponse.TotalTokens}",
            correlationId);

        var response = new AiChatResponse
        {
            Content = sanitizedResult.SanitizedContent,
            Model = llmResponse.Model,
            Provider = llmResponse.Provider.ToString(),
            PromptTokens = llmResponse.PromptTokens,
            CompletionTokens = llmResponse.CompletionTokens,
            TotalTokens = llmResponse.TotalTokens,
            LatencyMs = llmResponse.LatencyMs,
            HasPiiDetected = sanitizedResult.HasPii,
            PiiFindings = sanitizedResult.TotalFindings,
            CorrelationId = correlationId,
            RiskScore = Math.Max(validationResult.RiskScore, jailbreakResult.RiskScore)
        };

        return Ok(response);
    }

    /// <summary>
    /// Executes a tool with security authorization checks.
    /// </summary>
    [HttpPost("execute-tool")]
    [ProducesResponseType(typeof(ToolExecutionResponse), StatusCodes.Status200OK)]
    public async Task<IActionResult> ExecuteTool([FromBody] ToolExecutionRequest request)
    {
        var userId = User.Identity?.Name ?? "anonymous";
        var userRole = User.Claims.FirstOrDefault(c => c.Type == System.Security.Claims.ClaimTypes.Role)?.Value
                       ?? "User";
        var correlationId = Guid.NewGuid().ToString();

        // Authorize tool access
        var authResult = await _toolGuard.AuthorizeToolAsync(request.ToolName, userId, userRole, request.ResourceOwnerId);

        if (!authResult.IsAuthorized)
        {
            _logger.LogWarning("Tool access denied: User={UserId}, Tool={Tool}, Reason={Reason}",
                userId, request.ToolName, authResult.DeniedReason);

            await _auditService.LogAsync(AuditEventType.ToolExecution, $"Tool blocked: {request.ToolName}",
                userId, authResult.DeniedReason, correlationId);

            return StatusCode(403, new
            {
                error = "Tool access denied",
                reason = authResult.DeniedReason,
                correlationId
            });
        }

        // Log successful authorization
        await _auditService.LogAsync(AuditEventType.ToolExecution, $"Tool authorized: {request.ToolName}",
            userId, authResult is { HasPermission: true, IsOwnershipValidated: true } ? "Full access granted" : "Access granted with restrictions",
            correlationId);

        return Ok(new ToolExecutionResponse
        {
            IsAuthorized = true,
            ToolName = request.ToolName,
            UserId = userId,
            CorrelationId = correlationId,
            Message = $"Tool '{request.ToolName}' execution authorized"
        });
    }

    [HttpPost("provider/status")]
    public async Task<IActionResult> GetProviderStatus([FromServices] IEnumerable<ILlmProvider> providers)
    {
        var statuses = new List<object>();
        foreach (var provider in providers)
        {
            var available = await provider.IsAvailableAsync();
            statuses.Add(new
            {
                provider = provider.Provider.ToString(),
                model = provider.GetModelName(),
                available,
                checkedAt = DateTime.UtcNow
            });
        }
        return Ok(statuses);
    }

    private static ModelProvider DetermineProvider(string? model)
    {
        if (string.IsNullOrEmpty(model)) return ModelProvider.OpenAI;

        var lower = model.ToLowerInvariant();
        if (lower.Contains("gpt") || lower.Contains("openai")) return ModelProvider.OpenAI;
        if (lower.Contains("azure")) return ModelProvider.AzureOpenAI;
        if (lower.Contains("claude")) return ModelProvider.Claude;
        if (lower.Contains("gemini")) return ModelProvider.Gemini;
        if (lower.Contains("llama") || lower.Contains("mistral") || lower.Contains("command")) return ModelProvider.Ollama;
        return ModelProvider.OpenAI;
    }
}

public sealed record AiChatRequest(
    string Prompt,
    string? SystemPrompt = null,
    double Temperature = 0.7,
    int MaxTokens = 4096,
    string? Model = null);

public sealed record AiChatResponse
{
    public string Content { get; init; } = string.Empty;
    public string Model { get; init; } = string.Empty;
    public string Provider { get; init; } = string.Empty;
    public int PromptTokens { get; init; }
    public int CompletionTokens { get; init; }
    public int TotalTokens { get; init; }
    public long LatencyMs { get; init; }
    public bool HasPiiDetected { get; init; }
    public int PiiFindings { get; init; }
    public string CorrelationId { get; init; } = string.Empty;
    public double RiskScore { get; init; }
}

public sealed record ToolExecutionRequest(
    string ToolName,
    string? ResourceOwnerId = null);

public sealed record ToolExecutionResponse
{
    public bool IsAuthorized { get; init; }
    public string ToolName { get; init; } = string.Empty;
    public string UserId { get; init; } = string.Empty;
    public string CorrelationId { get; init; } = string.Empty;
    public string Message { get; init; } = string.Empty;
}
