using System.Net;
using System.Text;
using System.Text.Json;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AspNetCoreAISecurity.Infrastructure.Middleware;

public sealed class PromptValidationMiddleware
{
    private readonly RequestDelegate _next;

    public PromptValidationMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, IPromptGuard promptGuard,
        IAuditService auditService, ILogger<PromptValidationMiddleware> logger)
    {
        if (!IsAiRequest(context))
        {
            await _next(context);
            return;
        }

        var correlationId = Guid.NewGuid().ToString();
        context.Items["CorrelationId"] = correlationId;

        // Read the request body
        context.Request.Body.Position = 0;
        using var reader = new StreamReader(context.Request.Body, Encoding.UTF8, leaveOpen: true);
        var body = await reader.ReadToEndAsync();
        context.Request.Body.Position = 0;

        if (string.IsNullOrWhiteSpace(body))
        {
            await _next(context);
            return;
        }

        // Extract prompt from request body
        var prompt = ExtractPromptFromBody(body);
        if (string.IsNullOrWhiteSpace(prompt))
        {
            await _next(context);
            return;
        }

        var userId = context.User?.Identity?.Name ?? "anonymous";

        // Validate prompt
        var validationResult = await promptGuard.ValidateAsync(prompt, userId);

        var riskLevel = validationResult.RiskLevel;
        logger.LogInformation(
            "Prompt validation: User={UserId}, RiskScore={RiskScore}, RiskLevel={RiskLevel}, Category={Category}, Action={Action}, CorrelationId={CorrelationId}",
            userId, validationResult.RiskScore, riskLevel, validationResult.ThreatCategory,
            validationResult.RecommendedAction, correlationId);

        // Log to audit
        await auditService.LogSecurityIncidentAsync(new()
        {
            Title = $"Prompt Validation: {validationResult.ThreatCategory}",
            Description = validationResult.DetectionReason,
            ThreatCategory = validationResult.ThreatCategory,
            Severity = riskLevel,
            UserId = userId,
            CorrelationId = correlationId,
            Evidence = validationResult.DetectionEvidence,
            IsResolved = false
        });

        if (validationResult.RecommendedAction == Domain.Enums.RecommendedAction.Block)
        {
            logger.LogWarning("Prompt blocked: User={UserId}, Reason={Reason}, CorrelationId={CorrelationId}",
                userId, validationResult.DetectionReason, correlationId);

            context.Response.StatusCode = (int)HttpStatusCode.Forbidden;
            context.Response.ContentType = "application/json";
            var response = new
            {
                error = "Prompt blocked by security policy",
                reason = validationResult.DetectionReason,
                riskScore = validationResult.RiskScore,
                riskLevel = riskLevel.ToString(),
                threatCategory = validationResult.ThreatCategory.ToString(),
                correlationId,
                action = validationResult.RecommendedAction.ToString()
            };
            await context.Response.WriteAsync(JsonSerializer.Serialize(response));
            return;
        }

        // Store validation result and extracted prompt in context for downstream use
        context.Items["PromptValidationResult"] = validationResult;
        context.Items["Prompt"] = prompt;
        context.Items["CorrelationId"] = correlationId;

        await _next(context);
    }

    private static bool IsAiRequest(HttpContext context)
    {
        var path = context.Request.Path.Value?.ToLowerInvariant() ?? "";
        return path.Contains("/api/ai") || path.Contains("/api/llm") ||
               path.Contains("/api/security/validate") || path.Contains("/api/chat") ||
               path.Contains("/api/completion");
    }

    private static string ExtractPromptFromBody(string body)
    {
        try
        {
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;

            // Try common field names
            foreach (var field in new[] { "prompt", "message", "messages", "input", "content", "text" })
            {
                if (root.TryGetProperty(field, out var element))
                {
                    if (element.ValueKind == JsonValueKind.String)
                        return element.GetString() ?? "";

                    if (element.ValueKind == JsonValueKind.Array && element.GetArrayLength() > 0)
                    {
                        var lastMsg = element.EnumerateArray().Last();
                        if (lastMsg.TryGetProperty("content", out var content))
                            return content.GetString() ?? "";
                    }
                }
            }
        }
        catch (JsonException)
        {
            // Not JSON, treat entire body as prompt
        }

        return body;
    }
}
