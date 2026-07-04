using AspNetCoreAISecurity.Domain.Entities;

namespace AspNetCoreAISecurity.Domain.Interfaces;

public interface IPromptTemplateRepository
{
    Task<PromptTemplate?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default);
    Task<PromptTemplate?> GetByNameAsync(string name, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<PromptTemplate>> GetAllActiveAsync(CancellationToken cancellationToken = default);
    Task<PromptTemplate> CreateAsync(PromptTemplate template, CancellationToken cancellationToken = default);
    Task<PromptTemplate> UpdateAsync(PromptTemplate template, CancellationToken cancellationToken = default);
    Task<bool> DeleteAsync(Guid id, CancellationToken cancellationToken = default);
    Task<PromptVersion> AddVersionAsync(PromptVersion version, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<PromptVersion>> GetVersionsAsync(Guid templateId, CancellationToken cancellationToken = default);
    Task<PromptTemplate?> GetApprovedVersionAsync(string name, CancellationToken cancellationToken = default);
}
