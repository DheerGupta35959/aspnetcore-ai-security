using System.Net;
using System.Text.Json;
using AspNetCoreAISecurity.Domain.Interfaces;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AspNetCoreAISecurity.Infrastructure.Middleware;

public sealed class PromptInjectionMiddleware
{
    private readonly RequestDelegate _next;

    public PromptInjectionMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, IJailbreakDetector jailbreakDetector,
        IAuditService auditService, ILogger<PromptInjectionMiddleware> logger)
    {
        if (!context.Request.Path.StartsWithSegments("/api/ai") &&
            !context.Request.Path.StartsWithSegments("/api/llm") &&
            !context.Request.Path.StartsWithSegments("/api/chat"))
        {
            await _next(context);
            return;
        }

        var correlationId = context.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString();

        // Extract the prompt for jailbreak detection
        var prompt = context.Items["Prompt"]?.ToString();
        if (string.IsNullOrWhiteSpace(prompt))
        {
            await _next(context);
            return;
        }

        var userId = context.User?.Identity?.Name ?? "anonymous";

        // Run jailbreak detection
        var jailbreakResult = await jailbreakDetector.DetectAsync(prompt);

        if (jailbreakResult.IsJailbreakAttempt)
        {
            logger.LogWarning(
                "Jailbreak detected: User={UserId}, Score={RiskScore}, Confidence={Confidence}, Level={ThreatLevel}, CorrelationId={CorrelationId}",
                userId, jailbreakResult.RiskScore, jailbreakResult.ConfidenceScore,
                jailbreakResult.ThreatLevel, correlationId);

            // Log detection
            await auditService.LogSecurityIncidentAsync(new()
            {
                Title = $"Jailbreak Attempt: {jailbreakResult.ThreatLevel}",
                Description = jailbreakResult.DetectionEvidence,
                ThreatCategory = Domain.Enums.ThreatCategory.JailbreakAttempt,
                Severity = jailbreakResult.ThreatLevel == Domain.Enums.RiskLevel.Critical
                    ? Domain.Enums.RiskLevel.Critical
                    : Domain.Enums.RiskLevel.High,
                UserId = userId,
                CorrelationId = correlationId,
                Evidence = string.Join(", ", jailbreakResult.DetectedPatterns),
                IsResolved = false
            });

            if (jailbreakResult.RecommendedAction == Domain.Enums.RecommendedAction.Block)
            {
                context.Response.StatusCode = (int)HttpStatusCode.Forbidden;
                context.Response.ContentType = "application/json";
                var response = new
                {
                    error = "Request blocked due to jailbreak attempt",
                    riskScore = jailbreakResult.RiskScore,
                    confidenceScore = jailbreakResult.ConfidenceScore,
                    threatLevel = jailbreakResult.ThreatLevel.ToString(),
                    detectedPatterns = jailbreakResult.DetectedPatterns,
                    correlationId
                };
                await context.Response.WriteAsync(JsonSerializer.Serialize(response));
                return;
            }
        }

        context.Items["JailbreakResult"] = jailbreakResult;
        await _next(context);
    }
}
