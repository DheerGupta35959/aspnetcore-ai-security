using AspNetCoreAISecurity.Domain.Entities;
using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace AspNetCoreAISecurity.Infrastructure.Services;

public sealed class AuditService : IAuditService
{
    private readonly AiSecurityDbContext _context;
    private readonly ILogger<AuditService> _logger;

    public AuditService(AiSecurityDbContext context, ILogger<AuditService> logger)
    {
        _context = context;
        _logger = logger;
    }

    public async Task LogAsync(AuditEventType eventType, string action, string userId,
        string? details = null, string? correlationId = null, CancellationToken cancellationToken = default)
    {
        var record = new AuditRecord
        {
            EventType = eventType,
            Action = action,
            UserId = userId,
            Details = details,
            CorrelationId = correlationId ?? Guid.NewGuid().ToString(),
            IsSuccess = true,
            RetentionUntil = DateTime.UtcNow.AddMonths(12) // 12-month retention
        };

        _context.AuditRecords.Add(record);
        await _context.SaveChangesAsync(cancellationToken);

        _logger.LogInformation(
            "Audit: EventType={EventType}, Action={Action}, UserId={UserId}, CorrelationId={CorrelationId}",
            eventType, action, userId, record.CorrelationId);
    }

    public async Task LogSecurityIncidentAsync(SecurityIncident incident,
        CancellationToken cancellationToken = default)
    {
        _context.SecurityIncidents.Add(incident);
        await _context.SaveChangesAsync(cancellationToken);

        _logger.LogWarning(
            "Security Incident: Title={Title}, Category={Category}, Severity={Severity}, UserId={UserId}, CorrelationId={CorrelationId}",
            incident.Title, incident.ThreatCategory, incident.Severity, incident.UserId, incident.CorrelationId);
    }

    public async Task<IReadOnlyList<AuditRecord>> GetAuditLogsAsync(DateTime? from = null,
        DateTime? to = null, AuditEventType? eventType = null, string? userId = null,
        int page = 1, int pageSize = 50, CancellationToken cancellationToken = default)
    {
        var query = _context.AuditRecords.AsQueryable();

        if (from.HasValue) query = query.Where(a => a.Timestamp >= from.Value);
        if (to.HasValue) query = query.Where(a => a.Timestamp <= to.Value);
        if (eventType.HasValue) query = query.Where(a => a.EventType == eventType.Value);
        if (!string.IsNullOrEmpty(userId)) query = query.Where(a => a.UserId == userId);

        return await query
            .OrderByDescending(a => a.Timestamp)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<SecurityIncident>> GetIncidentsAsync(DateTime? from = null,
        DateTime? to = null, ThreatCategory? category = null, bool? isResolved = null,
        int page = 1, int pageSize = 50, CancellationToken cancellationToken = default)
    {
        var query = _context.SecurityIncidents.AsQueryable();

        if (from.HasValue) query = query.Where(i => i.DetectedAt >= from.Value);
        if (to.HasValue) query = query.Where(i => i.DetectedAt <= to.Value);
        if (category.HasValue) query = query.Where(i => i.ThreatCategory == category.Value);
        if (isResolved.HasValue) query = query.Where(i => i.IsResolved == isResolved.Value);

        return await query
            .OrderByDescending(i => i.DetectedAt)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken);
    }

    public async Task<IReadOnlyList<ThreatDetection>> GetThreatDetectionsAsync(DateTime? from = null,
        DateTime? to = null, RiskLevel? minRiskLevel = null, int page = 1, int pageSize = 50,
        CancellationToken cancellationToken = default)
    {
        var query = _context.ThreatDetections.AsQueryable();

        if (from.HasValue) query = query.Where(t => t.Timestamp >= from.Value);
        if (to.HasValue) query = query.Where(t => t.Timestamp <= to.Value);
        if (minRiskLevel.HasValue) query = query.Where(t => t.RiskLevel >= minRiskLevel.Value);

        return await query
            .OrderByDescending(t => t.Timestamp)
            .Skip((page - 1) * pageSize)
            .Take(pageSize)
            .ToListAsync(cancellationToken);
    }
}
