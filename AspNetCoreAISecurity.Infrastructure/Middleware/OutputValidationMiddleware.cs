using System.Net;
using System.Text;
using System.Text.Json;
using AspNetCoreAISecurity.Domain.Interfaces;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AspNetCoreAISecurity.Infrastructure.Middleware;

public sealed class OutputValidationMiddleware
{
    private readonly RequestDelegate _next;

    public OutputValidationMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context, IOutputFilter outputFilter,
        IAuditService auditService, ILogger<OutputValidationMiddleware> logger)
    {
        if (!IsAiResponse(context))
        {
            await _next(context);
            return;
        }

        // Capture the response body
        var originalBodyStream = context.Response.Body;
        using var responseBody = new MemoryStream();
        context.Response.Body = responseBody;

        await _next(context);

        // Read the response
        responseBody.Seek(0, SeekOrigin.Begin);
        var body = await new StreamReader(responseBody).ReadToEndAsync();
        responseBody.Seek(0, SeekOrigin.Begin);

        if (string.IsNullOrWhiteSpace(body) || context.Response.StatusCode != (int)HttpStatusCode.OK)
        {
            await responseBody.CopyToAsync(originalBodyStream);
            return;
        }

        var correlationId = context.Items["CorrelationId"]?.ToString() ?? Guid.NewGuid().ToString();

        // Sanitize the output
        var sanitizedResult = await outputFilter.SanitizeAsync(body);

        if (sanitizedResult.PiiDetections.Count > 0)
        {
            logger.LogWarning(
                "Output filtered: {TotalFindings} PII findings, Action={Action}, CorrelationId={CorrelationId}",
                sanitizedResult.TotalFindings, sanitizedResult.Action, correlationId);

            // Log PII detections
            foreach (var pii in sanitizedResult.PiiDetections)
            {
                await auditService.LogSecurityIncidentAsync(new()
                {
                    Title = $"PII Detected in Output: {pii.Category}",
                    Description = $"PII detected and {pii.Action} in model response",
                    ThreatCategory = Domain.Enums.ThreatCategory.SensitiveDataLeakage,
                    Severity = Domain.Enums.RiskLevel.Medium,
                    UserId = context.User?.Identity?.Name ?? "unknown",
                    CorrelationId = correlationId,
                    Evidence = pii.OriginalValue,
                    IsResolved = false
                });
            }
        }

        if (sanitizedResult.Action == Domain.Enums.RecommendedAction.Block)
        {
            logger.LogWarning("Output blocked due to sensitive content, CorrelationId={CorrelationId}", correlationId);

            context.Response.Body = originalBodyStream;
            context.Response.StatusCode = (int)HttpStatusCode.Forbidden;
            context.Response.ContentType = "application/json";
            var response = new
            {
                error = "Response blocked by output security policy",
                reason = "Sensitive content detected in model output",
                totalFindings = sanitizedResult.TotalFindings,
                correlationId
            };
            await context.Response.WriteAsync(JsonSerializer.Serialize(response));
            return;
        }

        // Write sanitized response
        context.Response.Body = originalBodyStream;
        context.Response.ContentType = "application/json";
        await context.Response.WriteAsync(sanitizedResult.SanitizedContent);
    }

    private static bool IsAiResponse(HttpContext context)
    {
        var path = context.Request.Path.Value?.ToLowerInvariant() ?? "";
        return path.Contains("/api/ai") || path.Contains("/api/llm") ||
               path.Contains("/api/security/scan-response");
    }
}
