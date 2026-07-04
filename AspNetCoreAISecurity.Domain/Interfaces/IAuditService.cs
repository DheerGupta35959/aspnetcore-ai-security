using AspNetCoreAISecurity.Domain.Entities;
using AspNetCoreAISecurity.Domain.Enums;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface IAuditService
{
    Task LogAsync(AuditEventType eventType, string action, string userId, string? details = null,
        string? correlationId = null, CancellationToken cancellationToken = default);
    Task LogSecurityIncidentAsync(SecurityIncident incident, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<AuditRecord>> GetAuditLogsAsync(DateTime? from = null, DateTime? to = null,
        AuditEventType? eventType = null, string? userId = null, int page = 1, int pageSize = 50,
        CancellationToken cancellationToken = default);
    Task<IReadOnlyList<SecurityIncident>> GetIncidentsAsync(DateTime? from = null, DateTime? to = null,
        ThreatCategory? category = null, bool? isResolved = null, int page = 1, int pageSize = 50,
        CancellationToken cancellationToken = default);
    Task<IReadOnlyList<ThreatDetection>> GetThreatDetectionsAsync(DateTime? from = null, DateTime? to = null,
        RiskLevel? minRiskLevel = null, int page = 1, int pageSize = 50,
        CancellationToken cancellationToken = default);
}
