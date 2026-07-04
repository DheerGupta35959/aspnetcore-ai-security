using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface IPiiDetector
{
    Task<IReadOnlyList<PiiDetectionResult>> DetectAsync(string content, CancellationToken cancellationToken = default);
    string MaskPii(string content, IReadOnlyList<PiiDetectionResult> detections);
    string RedactPii(string content, IReadOnlyList<PiiDetectionResult> detections);
    Task<OutputFilterResult> AnalyzeAndFilterAsync(string content, CancellationToken cancellationToken = default);
}
