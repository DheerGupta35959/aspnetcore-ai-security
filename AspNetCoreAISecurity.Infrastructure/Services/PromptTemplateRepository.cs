using AspNetCoreAISecurity.Domain.Entities;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace AspNetCoreAISecurity.Infrastructure.Services;

public sealed class PromptTemplateRepository : IPromptTemplateRepository
{
    private readonly AiSecurityDbContext _context;

    public PromptTemplateRepository(AiSecurityDbContext context)
    {
        _context = context;
    }

    public async Task<PromptTemplate?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default)
        => await _context.PromptTemplates
            .Include(t => t.Versions)
            .FirstOrDefaultAsync(t => t.Id == id, cancellationToken);

    public async Task<PromptTemplate?> GetByNameAsync(string name, CancellationToken cancellationToken = default)
        => await _context.PromptTemplates
            .Include(t => t.Versions)
            .FirstOrDefaultAsync(t => t.Name == name, cancellationToken);

    public async Task<IReadOnlyList<PromptTemplate>> GetAllActiveAsync(CancellationToken cancellationToken = default)
        => await _context.PromptTemplates
            .Where(t => t.IsActive)
            .Include(t => t.Versions)
            .OrderBy(t => t.Name)
            .ToListAsync(cancellationToken);

    public async Task<PromptTemplate> CreateAsync(PromptTemplate template, CancellationToken cancellationToken = default)
    {
        _context.PromptTemplates.Add(template);

        if (template.Versions.Count == 0)
        {
            template.Versions.Add(new PromptVersion
            {
                PromptTemplateId = template.Id,
                Version = "1.0.0",
                TemplateContent = template.TemplateContent,
                ChangeDescription = "Initial version",
                ChangedBy = template.CreatedBy,
                IsApproved = template.IsApproved,
                ApprovedBy = template.ApprovedBy,
                ApprovedAt = template.ApprovedAt,
                RiskScore = 0
            });
        }

        await _context.SaveChangesAsync(cancellationToken);
        return template;
    }

    public async Task<PromptTemplate> UpdateAsync(PromptTemplate template, CancellationToken cancellationToken = default)
    {
        _context.PromptTemplates.Update(template);
        await _context.SaveChangesAsync(cancellationToken);
        return template;
    }

    public async Task<bool> DeleteAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var template = await _context.PromptTemplates.FindAsync(new object[] { id }, cancellationToken);
        if (template == null) return false;

        _context.PromptTemplates.Remove(template);
        await _context.SaveChangesAsync(cancellationToken);
        return true;
    }

    public async Task<PromptVersion> AddVersionAsync(PromptVersion version, CancellationToken cancellationToken = default)
    {
        _context.PromptVersions.Add(version);
        await _context.SaveChangesAsync(cancellationToken);
        return version;
    }

    public async Task<IReadOnlyList<PromptVersion>> GetVersionsAsync(Guid templateId,
        CancellationToken cancellationToken = default)
        => await _context.PromptVersions
            .Where(v => v.PromptTemplateId == templateId)
            .OrderByDescending(v => v.Version)
            .ToListAsync(cancellationToken);

    public async Task<PromptTemplate?> GetApprovedVersionAsync(string name,
        CancellationToken cancellationToken = default)
        => await _context.PromptTemplates
            .Where(t => t.Name == name && t.IsApproved && t.IsActive)
            .Include(t => t.Versions.Where(v => v.IsApproved))
            .FirstOrDefaultAsync(cancellationToken);
}
