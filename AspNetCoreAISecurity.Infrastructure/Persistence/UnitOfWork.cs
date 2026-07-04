using AspNetCoreAISecurity.Domain.Entities;
using AspNetCoreAISecurity.Domain.Interfaces;
using Microsoft.EntityFrameworkCore;

namespace AspNetCoreAISecurity.Infrastructure.Persistence;

public interface IUnitOfWork : IDisposable
{
    IRepository<PromptAudit> PromptAudits { get; }
    IRepository<ThreatDetection> ThreatDetections { get; }
    IRepository<ToolExecution> ToolExecutions { get; }
    IRepository<RateLimitViolation> RateLimitViolations { get; }
    IRepository<SecurityIncident> SecurityIncidents { get; }
    IRepository<PromptTemplate> PromptTemplates { get; }
    IRepository<PromptVersion> PromptVersions { get; }
    IRepository<ModelUsage> ModelUsages { get; }
    IRepository<CostRecord> CostRecords { get; }
    IRepository<PiiDetection> PiiDetections { get; }
    IRepository<AuditRecord> AuditRecords { get; }
    Task<int> SaveChangesAsync(CancellationToken cancellationToken = default);
    Task BeginTransactionAsync(CancellationToken cancellationToken = default);
    Task CommitTransactionAsync(CancellationToken cancellationToken = default);
    Task RollbackTransactionAsync(CancellationToken cancellationToken = default);
}

public interface IRepository<T> where T : class
{
    Task<T?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<T>> GetAllAsync(CancellationToken cancellationToken = default);
    Task<IReadOnlyList<T>> FindAsync(System.Linq.Expressions.Expression<Func<T, bool>> predicate,
        CancellationToken cancellationToken = default);
    Task<T> AddAsync(T entity, CancellationToken cancellationToken = default);
    Task AddRangeAsync(IEnumerable<T> entities, CancellationToken cancellationToken = default);
    void Update(T entity);
    void Delete(T entity);
    Task<int> CountAsync(System.Linq.Expressions.Expression<Func<T, bool>>? predicate = null,
        CancellationToken cancellationToken = default);
    Task<IReadOnlyList<T>> GetPagedAsync(int page, int pageSize,
        System.Linq.Expressions.Expression<Func<T, bool>>? predicate = null,
        Func<IQueryable<T>, IOrderedQueryable<T>>? orderBy = null,
        CancellationToken cancellationToken = default);
}

public sealed class Repository<T> : IRepository<T> where T : class
{
    private readonly AiSecurityDbContext _context;
    private readonly DbSet<T> _dbSet;

    public Repository(AiSecurityDbContext context)
    {
        _context = context;
        _dbSet = context.Set<T>();
    }

    public async Task<T?> GetByIdAsync(Guid id, CancellationToken cancellationToken = default)
        => await _dbSet.FindAsync(new object[] { id }, cancellationToken);

    public async Task<IReadOnlyList<T>> GetAllAsync(CancellationToken cancellationToken = default)
        => await _dbSet.ToListAsync(cancellationToken);

    public async Task<IReadOnlyList<T>> FindAsync(System.Linq.Expressions.Expression<Func<T, bool>> predicate,
        CancellationToken cancellationToken = default)
        => await _dbSet.Where(predicate).ToListAsync(cancellationToken);

    public async Task<T> AddAsync(T entity, CancellationToken cancellationToken = default)
    {
        await _dbSet.AddAsync(entity, cancellationToken);
        return entity;
    }

    public async Task AddRangeAsync(IEnumerable<T> entities, CancellationToken cancellationToken = default)
        => await _dbSet.AddRangeAsync(entities, cancellationToken);

    public void Update(T entity) => _dbSet.Update(entity);

    public void Delete(T entity) => _dbSet.Remove(entity);

    public async Task<int> CountAsync(System.Linq.Expressions.Expression<Func<T, bool>>? predicate = null,
        CancellationToken cancellationToken = default)
        => predicate == null ? await _dbSet.CountAsync(cancellationToken) : await _dbSet.CountAsync(predicate, cancellationToken);

    public async Task<IReadOnlyList<T>> GetPagedAsync(int page, int pageSize,
        System.Linq.Expressions.Expression<Func<T, bool>>? predicate = null,
        Func<IQueryable<T>, IOrderedQueryable<T>>? orderBy = null,
        CancellationToken cancellationToken = default)
    {
        var query = predicate != null ? _dbSet.Where(predicate) : _dbSet.AsQueryable();
        if (orderBy != null) query = orderBy(query);
        return await query.Skip((page - 1) * pageSize).Take(pageSize).ToListAsync(cancellationToken);
    }
}

public sealed class UnitOfWork : IUnitOfWork
{
    private readonly AiSecurityDbContext _context;
    private readonly Dictionary<Type, object> _repositories = new();
    private Microsoft.EntityFrameworkCore.Storage.IDbContextTransaction? _transaction;

    public UnitOfWork(AiSecurityDbContext context)
    {
        _context = context;
    }

    public IRepository<T> GetRepository<T>() where T : class
    {
        var type = typeof(T);
        if (!_repositories.ContainsKey(type))
            _repositories[type] = new Repository<T>(_context);
        return (IRepository<T>)_repositories[type];
    }

    public IRepository<PromptAudit> PromptAudits => GetRepository<PromptAudit>();
    public IRepository<ThreatDetection> ThreatDetections => GetRepository<ThreatDetection>();
    public IRepository<ToolExecution> ToolExecutions => GetRepository<ToolExecution>();
    public IRepository<RateLimitViolation> RateLimitViolations => GetRepository<RateLimitViolation>();
    public IRepository<SecurityIncident> SecurityIncidents => GetRepository<SecurityIncident>();
    public IRepository<PromptTemplate> PromptTemplates => GetRepository<PromptTemplate>();
    public IRepository<PromptVersion> PromptVersions => GetRepository<PromptVersion>();
    public IRepository<ModelUsage> ModelUsages => GetRepository<ModelUsage>();
    public IRepository<CostRecord> CostRecords => GetRepository<CostRecord>();
    public IRepository<PiiDetection> PiiDetections => GetRepository<PiiDetection>();
    public IRepository<AuditRecord> AuditRecords => GetRepository<AuditRecord>();

    public async Task<int> SaveChangesAsync(CancellationToken cancellationToken = default)
        => await _context.SaveChangesAsync(cancellationToken);

    public async Task BeginTransactionAsync(CancellationToken cancellationToken = default)
        => _transaction = await _context.Database.BeginTransactionAsync(cancellationToken);

    public async Task CommitTransactionAsync(CancellationToken cancellationToken = default)
    {
        if (_transaction != null)
            await _transaction.CommitAsync(cancellationToken);
    }

    public async Task RollbackTransactionAsync(CancellationToken cancellationToken = default)
    {
        if (_transaction != null)
            await _transaction.RollbackAsync(cancellationToken);
    }

    public void Dispose()
    {
        _transaction?.Dispose();
        _context.Dispose();
    }
}
