using AspNetCoreAISecurity.Domain.Entities;
using Microsoft.EntityFrameworkCore;

namespace AspNetCoreAISecurity.Infrastructure.Persistence;

public sealed class AiSecurityDbContext : DbContext
{
    public AiSecurityDbContext(DbContextOptions<AiSecurityDbContext> options) : base(options)
    {
    }

    public DbSet<PromptAudit> PromptAudits => Set<PromptAudit>();
    public DbSet<ThreatDetection> ThreatDetections => Set<ThreatDetection>();
    public DbSet<ToolExecution> ToolExecutions => Set<ToolExecution>();
    public DbSet<RateLimitViolation> RateLimitViolations => Set<RateLimitViolation>();
    public DbSet<SecurityIncident> SecurityIncidents => Set<SecurityIncident>();
    public DbSet<PromptTemplate> PromptTemplates => Set<PromptTemplate>();
    public DbSet<PromptVersion> PromptVersions => Set<PromptVersion>();
    public DbSet<ModelUsage> ModelUsages => Set<ModelUsage>();
    public DbSet<CostRecord> CostRecords => Set<CostRecord>();
    public DbSet<PiiDetection> PiiDetections => Set<PiiDetection>();
    public DbSet<AuditRecord> AuditRecords => Set<AuditRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // PromptAudit
        modelBuilder.Entity<PromptAudit>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.PromptHash);
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => e.Timestamp);
            entity.HasIndex(e => e.CorrelationId);
            entity.Property(e => e.PromptHash).HasMaxLength(128);
            entity.Property(e => e.UserId).HasMaxLength(128);
            entity.Property(e => e.Model).HasMaxLength(128);
            entity.Property(e => e.CorrelationId).HasMaxLength(128);
            entity.Property(e => e.IpAddress).HasMaxLength(64);
            entity.Property(e => e.AuthorizationResult).HasMaxLength(64);
        });

        // ThreatDetection
        modelBuilder.Entity<ThreatDetection>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.ThreatCategory);
            entity.HasIndex(e => e.RiskLevel);
            entity.HasIndex(e => e.Timestamp);
            entity.HasIndex(e => e.CorrelationId);
            entity.Property(e => e.UserId).HasMaxLength(128);
            entity.Property(e => e.Model).HasMaxLength(128);
            entity.Property(e => e.CorrelationId).HasMaxLength(128);
            entity.Property(e => e.DetectionReason).HasMaxLength(2048);
        });

        // ToolExecution
        modelBuilder.Entity<ToolExecution>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.ToolName);
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => e.Timestamp);
            entity.HasIndex(e => e.CorrelationId);
            entity.Property(e => e.ToolName).HasMaxLength(128);
            entity.Property(e => e.UserId).HasMaxLength(128);
            entity.Property(e => e.UserRole).HasMaxLength(64);
            entity.Property(e => e.CorrelationId).HasMaxLength(128);
        });

        // RateLimitViolation
        modelBuilder.Entity<RateLimitViolation>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => e.Timestamp);
            entity.HasIndex(e => e.LimitType);
            entity.Property(e => e.UserId).HasMaxLength(128);
            entity.Property(e => e.LimitType).HasMaxLength(64);
            entity.Property(e => e.CorrelationId).HasMaxLength(128);
            entity.Property(e => e.ViolationReason).HasMaxLength(1024);
        });

        // SecurityIncident
        modelBuilder.Entity<SecurityIncident>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.ThreatCategory);
            entity.HasIndex(e => e.Severity);
            entity.HasIndex(e => e.DetectedAt);
            entity.HasIndex(e => e.CorrelationId);
            entity.Property(e => e.Title).HasMaxLength(256);
            entity.Property(e => e.UserId).HasMaxLength(128);
            entity.Property(e => e.CorrelationId).HasMaxLength(128);
            entity.Property(e => e.IpAddress).HasMaxLength(64);
        });

        // PromptTemplate
        modelBuilder.Entity<PromptTemplate>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.Name).IsUnique();
            entity.HasIndex(e => e.IsActive);
            entity.Property(e => e.Name).HasMaxLength(256);
            entity.Property(e => e.Version).HasMaxLength(32);
            entity.Property(e => e.CreatedBy).HasMaxLength(128);
            entity.HasMany(e => e.Versions)
                  .WithOne(v => v.PromptTemplate)
                  .HasForeignKey(v => v.PromptTemplateId)
                  .OnDelete(DeleteBehavior.Cascade);
        });

        // PromptVersion
        modelBuilder.Entity<PromptVersion>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => new { e.PromptTemplateId, e.Version }).IsUnique();
            entity.Property(e => e.Version).HasMaxLength(32);
            entity.Property(e => e.ChangedBy).HasMaxLength(128);
        });

        // ModelUsage
        modelBuilder.Entity<ModelUsage>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => e.Timestamp);
            entity.HasIndex(e => e.Provider);
            entity.Property(e => e.UserId).HasMaxLength(128);
            entity.Property(e => e.ModelName).HasMaxLength(128);
            entity.Property(e => e.CorrelationId).HasMaxLength(128);
        });

        // CostRecord
        modelBuilder.Entity<CostRecord>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => e.Timestamp);
            entity.HasIndex(e => e.Provider);
            entity.Property(e => e.UserId).HasMaxLength(128);
            entity.Property(e => e.ModelName).HasMaxLength(128);
            entity.Property(e => e.Currency).HasMaxLength(8);
            entity.Property(e => e.CorrelationId).HasMaxLength(128);
        });

        // PiiDetection
        modelBuilder.Entity<PiiDetection>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.Category);
            entity.HasIndex(e => e.Timestamp);
            entity.HasIndex(e => e.CorrelationId);
            entity.Property(e => e.CorrelationId).HasMaxLength(128);
            entity.Property(e => e.UserId).HasMaxLength(128);
            entity.Property(e => e.Source).HasMaxLength(64);
        });

        // AuditRecord
        modelBuilder.Entity<AuditRecord>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.EventType);
            entity.HasIndex(e => e.UserId);
            entity.HasIndex(e => e.Timestamp);
            entity.HasIndex(e => e.CorrelationId);
            entity.HasIndex(e => e.RetentionUntil);
            entity.Property(e => e.Action).HasMaxLength(256);
            entity.Property(e => e.UserId).HasMaxLength(128);
            entity.Property(e => e.CorrelationId).HasMaxLength(128);
            entity.Property(e => e.IpAddress).HasMaxLength(64);
            entity.Property(e => e.ResourceType).HasMaxLength(128);
            entity.Property(e => e.ResourceId).HasMaxLength(128);
        });
    }
}
