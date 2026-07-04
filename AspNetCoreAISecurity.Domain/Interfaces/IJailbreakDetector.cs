using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface IJailbreakDetector
{
    Task<JailbreakResult> DetectAsync(string prompt, CancellationToken cancellationToken = default);
    JailbreakResult Detect(string prompt);
    Task<IReadOnlyList<string>> GetKnownPatternsAsync(CancellationToken cancellationToken = default);
}
