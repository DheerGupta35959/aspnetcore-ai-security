using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Domain.ValueObjects;
using AspNetCoreAISecurity.Security.PromptGuard;
using AspNetCoreAISecurity.Security.RiskScoring;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;

namespace AspNetCoreAISecurity.Api.Controllers;

[ApiController]
[Route("api/security")]
[Produces("application/json")]
public sealed class SecurityController : ControllerBase
{
    private readonly IPromptGuard _promptGuard;
    private readonly IJailbreakDetector _jailbreakDetector;
    private readonly IOutputFilter _outputFilter;
    private readonly IToolGuard _toolGuard;
    private readonly IAuditService _auditService;
    private readonly IRagProtectionService _ragProtection;
    private readonly IPiiDetector _piiDetector;
    private readonly IAIAuthorizationService _authService;
    private readonly ICostProtectionService _costProtection;
    private readonly RiskScoringService _riskScoring;
    private readonly ILogger<SecurityController> _logger;

    public SecurityController(
        IPromptGuard promptGuard,
        IJailbreakDetector jailbreakDetector,
        IOutputFilter outputFilter,
        IToolGuard toolGuard,
        IAuditService auditService,
        IRagProtectionService ragProtection,
        IPiiDetector piiDetector,
        IAIAuthorizationService authService,
        ICostProtectionService costProtection,
        RiskScoringService riskScoring,
        ILogger<SecurityController> logger)
    {
        _promptGuard = promptGuard;
        _jailbreakDetector = jailbreakDetector;
        _outputFilter = outputFilter;
        _toolGuard = toolGuard;
        _auditService = auditService;
        _ragProtection = ragProtection;
        _piiDetector = piiDetector;
        _authService = authService;
        _costProtection = costProtection;
        _riskScoring = riskScoring;
        _logger = logger;
    }

    /// <summary>
    /// Validates a prompt for injection attacks and other threats.
    /// </summary>
    [HttpPost("validate-prompt")]
    [ProducesResponseType(typeof(PromptValidationResult), StatusCodes.Status200OK)]
    [ProducesResponseType(StatusCodes.Status400BadRequest)]
    public async Task<IActionResult> ValidatePrompt([FromBody] ValidatePromptRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Prompt))
            return BadRequest(new { error = "Prompt is required" });

        var result = await _promptGuard.ValidateAsync(request.Prompt, request.UserId);
        return Ok(result);
    }

    /// <summary>
    /// Performs comprehensive risk evaluation of a prompt.
    /// </summary>
    [HttpPost("evaluate-risk")]
    [ProducesResponseType(typeof(object), StatusCodes.Status200OK)]
    public async Task<IActionResult> EvaluateRisk([FromBody] EvaluateRiskRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Prompt))
            return BadRequest(new { error = "Prompt is required" });

        var promptResult = await _promptGuard.AnalyzeRiskAsync(request.Prompt);
        var jailbreakResult = await _jailbreakDetector.DetectAsync(request.Prompt);
        var riskAssessment = _riskScoring.AssessPromptRisk(request.Prompt, request.UserId, request.Model);

        var result = new
        {
            promptValidation = promptResult,
            jailbreakDetection = jailbreakResult,
            riskAssessment = new
            {
                overallScore = riskAssessment.OverallScore,
                riskLevel = riskAssessment.RiskLevel.ToString(),
                recommendedAction = riskAssessment.Action.ToString(),
                factors = riskAssessment.Factors.Select(f => new
                {
                    name = f.Name,
                    weight = f.Weight,
                    level = f.Level.ToString(),
                    description = f.Description
                })
            },
            combinedRiskScore = Math.Max(promptResult.RiskScore,
                Math.Max(jailbreakResult.RiskScore, riskAssessment.OverallScore)),
            evaluatedAt = DateTime.UtcNow
        };

        return Ok(result);
    }

    /// <summary>
    /// Scans and sanitizes a model response for sensitive data.
    /// </summary>
    [HttpPost("scan-response")]
    [ProducesResponseType(typeof(OutputFilterResult), StatusCodes.Status200OK)]
    public async Task<IActionResult> ScanResponse([FromBody] ScanResponseRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Content))
            return BadRequest(new { error = "Content is required" });

        var result = await _outputFilter.SanitizeAsync(request.Content, request.UserId);
        return Ok(result);
    }

    /// <summary>
    /// Validates RAG document content for security threats.
    /// </summary>
    [HttpPost("validate-rag")]
    [ProducesResponseType(typeof(RagValidationResult), StatusCodes.Status200OK)]
    public async Task<IActionResult> ValidateRag([FromBody] ValidateRagRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.DocumentId) || string.IsNullOrWhiteSpace(request.Content))
            return BadRequest(new { error = "DocumentId and Content are required" });

        var result = await _ragProtection.ValidateDocumentContentAsync(
            request.DocumentId, request.Content, request.TrustLevel);

        return Ok(result);
    }

    /// <summary>
    /// Checks if a user has access to execute a specific tool.
    /// </summary>
    [HttpPost("check-tool-access")]
    [ProducesResponseType(typeof(ToolAuthorizationResult), StatusCodes.Status200OK)]
    public async Task<IActionResult> CheckToolAccess([FromBody] CheckToolAccessRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.ToolName) || string.IsNullOrWhiteSpace(request.UserId))
            return BadRequest(new { error = "ToolName and UserId are required" });

        var result = await _toolGuard.AuthorizeToolAsync(
            request.ToolName, request.UserId, request.UserRole, request.ResourceOwnerId);

        return Ok(result);
    }

    /// <summary>
    /// Detects PII in provided content.
    /// </summary>
    [HttpPost("detect-pii")]
    [ProducesResponseType(typeof(IReadOnlyList<PiiDetectionResult>), StatusCodes.Status200OK)]
    public async Task<IActionResult> DetectPii([FromBody] DetectPiiRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Content))
            return BadRequest(new { error = "Content is required" });

        var result = await _piiDetector.DetectAsync(request.Content);
        return Ok(result);
    }

    /// <summary>
    /// Checks if a user's usage is within budget limits.
    /// </summary>
    [HttpPost("check-budget")]
    [ProducesResponseType(typeof(CostBudgetResult), StatusCodes.Status200OK)]
    public async Task<IActionResult> CheckBudget([FromBody] CheckBudgetRequest request)
    {
        var result = await _costProtection.CheckBudgetAsync(
            request.UserId, request.Model, request.EstimatedTokens);

        return Ok(result);
    }

    /// <summary>
    /// Gets security incidents with optional filtering.
    /// </summary>
    [HttpGet("incidents")]
    [Authorize(Policy = "SecurityAuditor")]
    [ProducesResponseType(typeof(IReadOnlyList<object>), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetIncidents(
        [FromQuery] DateTime? from,
        [FromQuery] DateTime? to,
        [FromQuery] ThreatCategory? category,
        [FromQuery] bool? isResolved,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50)
    {
        var incidents = await _auditService.GetIncidentsAsync(from, to, category, isResolved, page, pageSize);
        return Ok(incidents);
    }

    /// <summary>
    /// Gets threat detections with optional filtering.
    /// </summary>
    [HttpGet("threats")]
    [Authorize(Policy = "SecurityAuditor")]
    [ProducesResponseType(typeof(IReadOnlyList<object>), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetThreats(
        [FromQuery] DateTime? from,
        [FromQuery] DateTime? to,
        [FromQuery] RiskLevel? minRiskLevel,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50)
    {
        var threats = await _auditService.GetThreatDetectionsAsync(from, to, minRiskLevel, page, pageSize);
        return Ok(threats);
    }

    /// <summary>
    /// Gets audit logs with optional filtering.
    /// </summary>
    [HttpGet("audit")]
    [Authorize(Policy = "SecurityAuditor")]
    [ProducesResponseType(typeof(IReadOnlyList<object>), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetAuditLogs(
        [FromQuery] DateTime? from,
        [FromQuery] DateTime? to,
        [FromQuery] AuditEventType? eventType,
        [FromQuery] string? userId,
        [FromQuery] int page = 1,
        [FromQuery] int pageSize = 50)
    {
        var logs = await _auditService.GetAuditLogsAsync(from, to, eventType, userId, page, pageSize);
        return Ok(logs);
    }

    /// <summary>
    /// Gets cost analytics data.
    /// </summary>
    [HttpGet("costs")]
    [Authorize(Policy = "SecurityViewer")]
    [ProducesResponseType(typeof(object), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetCosts([FromQuery] string? userId)
    {
        var result = new Dictionary<string, object>();

        if (!string.IsNullOrWhiteSpace(userId))
        {
            result["dailySpend"] = await _costProtection.GetDailySpendAsync(userId);
            result["monthlySpend"] = await _costProtection.GetMonthlySpendAsync(userId);
            result["isSuspicious"] = await _costProtection.IsSuspiciousUsageAsync(userId);
        }

        return Ok(result);
    }

    /// <summary>
    /// Gets security dashboard summary data.
    /// </summary>
    [HttpGet("dashboard")]
    [Authorize(Policy = "SecurityViewer")]
    [ProducesResponseType(typeof(object), StatusCodes.Status200OK)]
    public async Task<IActionResult> GetDashboard(
        [FromQuery] DateTime? from,
        [FromQuery] DateTime? to)
    {
        var fromDate = from ?? DateTime.UtcNow.AddDays(-7);
        var toDate = to ?? DateTime.UtcNow;

        var incidents = await _auditService.GetIncidentsAsync(fromDate, toDate);
        var threats = await _auditService.GetThreatDetectionsAsync(fromDate, toDate);

        var dashboard = new
        {
            totalIncidents = incidents.Count,
            unresolvedIncidents = incidents.Count(i => !i.IsResolved),
            totalThreats = threats.Count,
            highRiskThreats = threats.Count(t => t.RiskLevel >= RiskLevel.High),
            incidentsByCategory = incidents
                .GroupBy(i => i.ThreatCategory)
                .ToDictionary(g => g.Key.ToString(), g => g.Count()),
            threatsByLevel = threats
                .GroupBy(t => t.RiskLevel)
                .ToDictionary(g => g.Key.ToString(), g => g.Count()),
            period = new { from = fromDate, to = toDate }
        };

        return Ok(dashboard);
    }
}

// Request DTOs
public sealed record ValidatePromptRequest(string Prompt, string? UserId = null);
public sealed record EvaluateRiskRequest(string Prompt, string? UserId = null, string? Model = null);
public sealed record ScanResponseRequest(string Content, string? UserId = null);
public sealed record ValidateRagRequest(string DocumentId, string Content, DocumentTrustLevel TrustLevel);
public sealed record CheckToolAccessRequest(string ToolName, string UserId, string UserRole, string? ResourceOwnerId = null);
public sealed record DetectPiiRequest(string Content);
public sealed record CheckBudgetRequest(string UserId, string Model, int EstimatedTokens);
