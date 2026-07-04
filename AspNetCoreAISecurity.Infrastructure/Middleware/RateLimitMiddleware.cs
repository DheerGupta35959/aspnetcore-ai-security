using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace AspNetCoreAISecurity.Infrastructure.Middleware;

public sealed class RateLimitMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ConcurrentDictionary<string, RateLimitTracker> _trackers = new();
    private readonly RateLimitOptions _options;

    public RateLimitMiddleware(RequestDelegate next, RateLimitOptions? options = null)
    {
        _next = next;
        _options = options ?? new RateLimitOptions();
    }

    public async Task InvokeAsync(HttpContext context, ILogger<RateLimitMiddleware> logger)
    {
        if (!IsRateLimitedPath(context))
        {
            await _next(context);
            return;
        }

        var userId = context.User?.Identity?.Name ?? "anonymous";
        var apiKey = context.Request.Headers["X-API-Key"].FirstOrDefault();
        var sessionId = context.Request.Headers["X-Session-Id"].FirstOrDefault();
        var clientId = apiKey ?? userId;
        var path = context.Request.Path.Value?.ToLowerInvariant() ?? "";

        // Check per-user rate limit
        var userTracker = _trackers.GetOrAdd($"user:{userId}", _ => new RateLimitTracker(_options.MaxRequestsPerMinute, TimeSpan.FromMinutes(1)));
        if (!userTracker.TryAcquire())
        {
            logger.LogWarning("Rate limit exceeded for user: {UserId}, Path: {Path}", userId, path);
            await WriteRateLimitResponse(context, "User rate limit exceeded", userTracker, logger);
            return;
        }

        // Check per-API key rate limit
        if (!string.IsNullOrEmpty(apiKey))
        {
            var keyTracker = _trackers.GetOrAdd($"key:{apiKey}", _ => new RateLimitTracker(_options.MaxRequestsPerMinute * 2, TimeSpan.FromMinutes(1)));
            if (!keyTracker.TryAcquire())
            {
                logger.LogWarning("Rate limit exceeded for API key: {ApiKey}, User: {UserId}", apiKey[..8], userId);
                await WriteRateLimitResponse(context, "API key rate limit exceeded", keyTracker, logger);
                return;
            }
        }

        // Check per-session rate limit
        if (!string.IsNullOrEmpty(sessionId))
        {
            var sessionTracker = _trackers.GetOrAdd($"session:{sessionId}", _ => new RateLimitTracker(_options.MaxRequestsPerSession, TimeSpan.FromMinutes(1)));
            if (!sessionTracker.TryAcquire())
            {
                logger.LogWarning("Rate limit exceeded for session: {SessionId}, User: {UserId}", sessionId[..8], userId);
                await WriteRateLimitResponse(context, "Session rate limit exceeded", sessionTracker, logger);
                return;
            }
        }

        // Check per-model rate limit
        if (context.Request.Headers.TryGetValue("X-Model", out var modelValues))
        {
            var model = modelValues.FirstOrDefault();
            if (!string.IsNullOrEmpty(model))
            {
                var modelTracker = _trackers.GetOrAdd($"model:{model}", _ => new RateLimitTracker(_options.MaxRequestsPerModel, TimeSpan.FromMinutes(1)));
                if (!modelTracker.TryAcquire())
                {
                    logger.LogWarning("Rate limit exceeded for model: {Model}, User: {UserId}", model, userId);
                    await WriteRateLimitResponse(context, $"Model rate limit exceeded for {model}", modelTracker, logger);
                    return;
                }
            }
        }

        context.Items["RateLimitTracker"] = userTracker;
        await _next(context);
    }

    private static async Task WriteRateLimitResponse(HttpContext context, string message,
        RateLimitTracker tracker, ILogger logger)
    {
        context.Response.StatusCode = (int)HttpStatusCode.TooManyRequests;
        context.Response.ContentType = "application/json";
        context.Response.Headers["Retry-After"] = tracker.GetRetryAfter().TotalSeconds.ToString("F0");

        var response = new
        {
            error = "rate_limit_exceeded",
            message,
            retryAfter = tracker.GetRetryAfter().TotalSeconds,
            limit = tracker.MaxRequests,
            remaining = tracker.GetRemainingCount()
        };

        await context.Response.WriteAsync(JsonSerializer.Serialize(response));
    }

    private static bool IsRateLimitedPath(HttpContext context)
    {
        var path = context.Request.Path.Value?.ToLowerInvariant() ?? "";
        // Apply rate limiting to AI endpoints
        return path.StartsWith("/api/ai/") || path.StartsWith("/api/llm/") ||
               path.StartsWith("/api/security/") || path.StartsWith("/api/dashboard/");
    }

    public sealed class RateLimitOptions
    {
        public int MaxRequestsPerMinute { get; set; } = 60;
        public int MaxRequestsPerSession { get; set; } = 30;
        public int MaxRequestsPerModel { get; set; } = 100;
        public int MaxConcurrentRequests { get; set; } = 10;
    }

    public sealed class RateLimitTracker
    {
        private readonly object _lock = new();
        private readonly Queue<DateTime> _requestTimestamps = new();
        private readonly TimeSpan _window;
        public int MaxRequests { get; }

        public RateLimitTracker(int maxRequests, TimeSpan window)
        {
            MaxRequests = maxRequests;
            _window = window;
        }

        public bool TryAcquire()
        {
            lock (_lock)
            {
                var now = DateTime.UtcNow;
                var cutoff = now - _window;

                while (_requestTimestamps.Count > 0 && _requestTimestamps.Peek() < cutoff)
                    _requestTimestamps.Dequeue();

                if (_requestTimestamps.Count >= MaxRequests)
                    return false;

                _requestTimestamps.Enqueue(now);
                return true;
            }
        }

        public TimeSpan GetRetryAfter()
        {
            lock (_lock)
            {
                if (_requestTimestamps.Count == 0)
                    return TimeSpan.Zero;

                var oldest = _requestTimestamps.Peek();
                var retryAfter = oldest + _window - DateTime.UtcNow;
                return retryAfter > TimeSpan.Zero ? retryAfter : TimeSpan.Zero;
            }
        }

        public int GetRemainingCount()
        {
            lock (_lock)
            {
                var now = DateTime.UtcNow;
                var cutoff = now - _window;

                while (_requestTimestamps.Count > 0 && _requestTimestamps.Peek() < cutoff)
                    _requestTimestamps.Dequeue();

                return Math.Max(0, MaxRequests - _requestTimestamps.Count);
            }
        }
    }
}
