using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Domain.ValueObjects;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface IRagProtectionService
{
    Task<RagValidationResult> ValidateDocumentContentAsync(string documentId, string content,
        DocumentTrustLevel trustLevel, CancellationToken cancellationToken = default);
    Task<RagValidationResult> ValidateChunkAsync(string documentId, string chunk,
        DocumentTrustLevel trustLevel, int chunkIndex, CancellationToken cancellationToken = default);
    Task<string> SanitizeContentAsync(string content, CancellationToken cancellationToken = default);
    Task<bool> IsSourceTrustedAsync(string sourceUri, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<RagValidationResult>> BatchValidateAsync(
        IReadOnlyList<(string DocumentId, string Content, DocumentTrustLevel TrustLevel)> documents,
        CancellationToken cancellationToken = default);
}
