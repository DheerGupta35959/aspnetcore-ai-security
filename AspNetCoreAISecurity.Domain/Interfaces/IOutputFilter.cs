using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface IOutputFilter
{
    Task<OutputFilterResult> SanitizeAsync(string content, string? userId = null, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<PiiDetectionResult>> DetectPiiAsync(string content, CancellationToken cancellationToken = default);
    string MaskSensitiveData(string content);
    string RedactSensitiveData(string content);
}
