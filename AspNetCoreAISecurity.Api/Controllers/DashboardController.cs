using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Infrastructure.Persistence;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace AspNetCoreAISecurity.Api.Controllers;

[ApiController]
[Route("api/dashboard")]
[Authorize(Policy = "SecurityViewer")]
[Produces("application/json")]
public sealed class DashboardController : ControllerBase
{
    private readonly AiSecurityDbContext _context;
    private readonly IAuditService _auditService;
    private readonly ILogger<DashboardController> _logger;

    public DashboardController(AiSecurityDbContext context, IAuditService auditService,
        ILogger<DashboardController> logger)
    {
        _context = context;
        _auditService = auditService;
        _logger = logger;
    }

    /// <summary>
    /// Gets security overview data for the dashboard.
    /// </summary>
    [HttpGet("overview")]
    public async Task<IActionResult> GetOverview([FromQuery] int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var totalRequests = await _context.PromptAudits.CountAsync(a => a.Timestamp >= since);
        var blockedRequests = await _context.PromptAudits.CountAsync(a => a.Timestamp >= since && a.IsBlocked);
        var totalThreats = await _context.ThreatDetections.CountAsync(t => t.Timestamp >= since);
        var criticalThreats = await _context.ThreatDetections.CountAsync(t => t.Timestamp >= since && t.RiskLevel >= RiskLevel.High);
        var totalIncidents = await _context.SecurityIncidents.CountAsync(i => i.DetectedAt >= since && !i.IsResolved);
        var piiFindings = await _context.PiiDetections.CountAsync(p => p.Timestamp >= since);
        var rateLimitViolations = await _context.RateLimitViolations.CountAsync(r => r.Timestamp >= since);
        var totalCost = await _context.CostRecords.Where(c => c.Timestamp >= since).SumAsync(c => (double?)c.TotalCost) ?? 0;

        return Ok(new
        {
            totalRequests,
            blockedRequests,
            blockRate = totalRequests > 0 ? Math.Round((double)blockedRequests / totalRequests * 100, 2) : 0,
            totalThreats,
            criticalThreats,
            totalIncidents,
            piiFindings,
            rateLimitViolations,
            totalCost = Math.Round(totalCost, 4),
            period = new { from = since, to = DateTime.UtcNow }
        });
    }

    /// <summary>
    /// Gets threat detection trends data.
    /// </summary>
    [HttpGet("threats/trend")]
    public async Task<IActionResult> GetThreatTrend([FromQuery] int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var threats = await _context.ThreatDetections
            .Where(t => t.Timestamp >= since)
            .GroupBy(t => new { t.Timestamp.Date, t.ThreatCategory })
            .Select(g => new
            {
                date = g.Key.Date,
                category = g.Key.ThreatCategory.ToString(),
                count = g.Count(),
                maxRisk = g.Max(t => t.RiskScore)
            })
            .OrderBy(t => t.date)
            .ToListAsync();

        return Ok(threats);
    }

    /// <summary>
    /// Gets prompt injection statistics.
    /// </summary>
    [HttpGet("threats/prompt-injection")]
    public async Task<IActionResult> GetPromptInjections([FromQuery] int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var injections = await _context.ThreatDetections
            .Where(t => t.Timestamp >= since && t.ThreatCategory == ThreatCategory.PromptInjection)
            .OrderByDescending(t => t.Timestamp)
            .Take(100)
            .ToListAsync();

        return Ok(new
        {
            total = await _context.ThreatDetections
                .CountAsync(t => t.Timestamp >= since && t.ThreatCategory == ThreatCategory.PromptInjection),
            items = injections.Select(i => new
            {
                i.Id,
                i.RiskScore,
                i.ConfidenceScore,
                riskLevel = i.RiskLevel.ToString(),
                i.DetectionReason,
                i.UserId,
                i.Model,
                i.Timestamp
            })
        });
    }

    /// <summary>
    /// Gets jailbreak attempt statistics.
    /// </summary>
    [HttpGet("threats/jailbreak")]
    public async Task<IActionResult> GetJailbreakAttempts([FromQuery] int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var jailbreaks = await _context.ThreatDetections
            .Where(t => t.Timestamp >= since && t.ThreatCategory == ThreatCategory.JailbreakAttempt)
            .OrderByDescending(t => t.Timestamp)
            .Take(100)
            .ToListAsync();

        return Ok(new
        {
            total = await _context.ThreatDetections
                .CountAsync(t => t.Timestamp >= since && t.ThreatCategory == ThreatCategory.JailbreakAttempt),
            items = jailbreaks.Select(i => new
            {
                i.Id,
                i.RiskScore,
                i.ConfidenceScore,
                riskLevel = i.RiskLevel.ToString(),
                detectionEvidence = i.DetectionEvidence[..Math.Min(i.DetectionEvidence.Length, 200)],
                i.UserId,
                i.Timestamp
            })
        });
    }

    /// <summary>
    /// Gets tool execution statistics.
    /// </summary>
    [HttpGet("tools/access")]
    public async Task<IActionResult> GetToolAccess([FromQuery] int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var tools = await _context.ToolExecutions
            .Where(t => t.Timestamp >= since)
            .GroupBy(t => t.ToolName)
            .Select(g => new
            {
                toolName = g.Key,
                totalExecutions = g.Count(),
                authorizedCount = g.Count(t => t.IsAuthorized),
                deniedCount = g.Count(t => !t.IsAuthorized),
                uniqueUsers = g.Select(t => t.UserId).Distinct().Count()
            })
            .OrderByDescending(t => t.totalExecutions)
            .ToListAsync();

        return Ok(tools);
    }

    /// <summary>
    /// Gets PII detection statistics.
    /// </summary>
    [HttpGet("pii/detections")]
    public async Task<IActionResult> GetPiiDetections([FromQuery] int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var piiData = await _context.PiiDetections
            .Where(p => p.Timestamp >= since)
            .GroupBy(p => p.Category)
            .Select(g => new
            {
                category = g.Key.ToString(),
                count = g.Count(),
                avgConfidence = g.Average(p => p.ConfidenceScore),
                actions = g.GroupBy(p => p.Action).Select(a => new
                {
                    action = a.Key.ToString(),
                    count = a.Count()
                })
            })
            .OrderByDescending(p => p.count)
            .ToListAsync();

        return Ok(new
        {
            total = await _context.PiiDetections.CountAsync(p => p.Timestamp >= since),
            byCategory = piiData
        });
    }

    /// <summary>
    /// Gets rate limit violation statistics.
    /// </summary>
    [HttpGet("ratelimit/violations")]
    public async Task<IActionResult> GetRateLimitViolations([FromQuery] int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var violations = await _context.RateLimitViolations
            .Where(r => r.Timestamp >= since)
            .GroupBy(r => r.LimitType)
            .Select(g => new
            {
                limitType = g.Key,
                count = g.Count(),
                uniqueUsers = g.Select(r => r.UserId).Distinct().Count(),
                peakCount = g.Max(r => r.CurrentCount)
            })
            .OrderByDescending(v => v.count)
            .ToListAsync();

        return Ok(new
        {
            total = await _context.RateLimitViolations.CountAsync(r => r.Timestamp >= since),
            violations
        });
    }

    /// <summary>
    /// Gets cost analytics data.
    /// </summary>
    [HttpGet("cost/analytics")]
    public async Task<IActionResult> GetCostAnalytics([FromQuery] int days = 30)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var dailyCosts = await _context.CostRecords
            .Where(c => c.Timestamp >= since)
            .GroupBy(c => c.Timestamp.Date)
            .Select(g => new
            {
                date = g.Key,
                totalCost = Math.Round(g.Sum(c => c.TotalCost), 4),
                requestCount = g.Count(),
                avgCost = Math.Round(g.Average(c => c.TotalCost), 6)
            })
            .OrderBy(c => c.date)
            .ToListAsync();

        var byModel = await _context.CostRecords
            .Where(c => c.Timestamp >= since)
            .GroupBy(c => c.ModelName)
            .Select(g => new
            {
                model = g.Key,
                totalCost = Math.Round(g.Sum(c => c.TotalCost), 4),
                totalTokens = g.Sum(c => c.PromptTokens + c.CompletionTokens),
                requestCount = g.Count()
            })
            .OrderByDescending(c => c.totalCost)
            .ToListAsync();

        return Ok(new
        {
            totalCost = Math.Round(await _context.CostRecords.Where(c => c.Timestamp >= since).SumAsync(c => (double?)c.TotalCost) ?? 0, 4),
            dailyCosts,
            byModel
        });
    }

    /// <summary>
    /// Gets model usage statistics.
    /// </summary>
    [HttpGet("model/usage")]
    public async Task<IActionResult> GetModelUsage([FromQuery] int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var usage = await _context.ModelUsages
            .Where(m => m.Timestamp >= since)
            .GroupBy(m => m.ModelName)
            .Select(g => new
            {
                model = g.Key,
                totalRequests = g.Count(),
                totalTokens = g.Sum(m => m.TotalTokens),
                avgLatencyMs = g.Average(m => m.LatencyMs),
                successRate = g.Average(m => m.IsSuccessful ? 1 : 0) * 100,
                uniqueUsers = g.Select(m => m.UserId).Distinct().Count()
            })
            .OrderByDescending(m => m.totalRequests)
            .ToListAsync();

        return Ok(usage);
    }

    /// <summary>
    /// Gets risk trend data.
    /// </summary>
    [HttpGet("risks/trend")]
    public async Task<IActionResult> GetRiskTrends([FromQuery] int days = 7)
    {
        var since = DateTime.UtcNow.AddDays(-days);

        var trends = await _context.ThreatDetections
            .Where(t => t.Timestamp >= since)
            .GroupBy(t => t.Timestamp.Date)
            .Select(g => new
            {
                date = g.Key,
                avgRiskScore = g.Average(t => t.RiskScore),
                maxRiskScore = g.Max(t => t.RiskScore),
                totalDetections = g.Count(),
                criticalCount = g.Count(t => t.RiskLevel == RiskLevel.Critical),
                highCount = g.Count(t => t.RiskLevel == RiskLevel.High)
            })
            .OrderBy(t => t.date)
            .ToListAsync();

        return Ok(trends);
    }
}
