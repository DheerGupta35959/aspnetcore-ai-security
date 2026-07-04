using System.Reflection;
using AspNetCoreAISecurity.Domain.Interfaces;
using AspNetCoreAISecurity.Infrastructure.Middleware;
using AspNetCoreAISecurity.Infrastructure.Persistence;
using AspNetCoreAISecurity.Infrastructure.Services;
using AspNetCoreAISecurity.Observability;
using AspNetCoreAISecurity.Providers.OpenAI;
using AspNetCoreAISecurity.Providers.AzureOpenAI;
using AspNetCoreAISecurity.Providers.Claude;
using AspNetCoreAISecurity.Providers.Gemini;
using AspNetCoreAISecurity.Providers.Ollama;
using AspNetCoreAISecurity.Security.Authorization;
using AspNetCoreAISecurity.Security.CostProtection;
using AspNetCoreAISecurity.Security.JailbreakDetector;
using AspNetCoreAISecurity.Security.OutputFilter;
using AspNetCoreAISecurity.Security.PiiProtection;
using AspNetCoreAISecurity.Security.PromptGuard;
using AspNetCoreAISecurity.Security.RagProtection;
using AspNetCoreAISecurity.Security.RiskScoring;
using AspNetCoreAISecurity.Security.ToolGuard;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.EntityFrameworkCore;
using Microsoft.OpenApi.Models;
using OpenTelemetry.Metrics;
using OpenTelemetry.Resources;
using OpenTelemetry.Trace;
using Serilog;

var builder = WebApplication.CreateBuilder(args);

// ──────────────────────────────────────────────
// Serilog Configuration
// ──────────────────────────────────────────────
Log.Logger = new LoggerConfiguration()
    .ReadFrom.Configuration(builder.Configuration)
    .Enrich.FromLogContext()
        .WriteTo.Console(outputTemplate: "[{Timestamp:HH:mm:ss} {Level:u3}] {Message:lj}{NewLine}{Exception}")
    .WriteTo.File("logs/ai-security-.log",
        rollingInterval: RollingInterval.Day,
        retainedFileCountLimit: 90,
        outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level:u3}] {CorrelationId} {Message:lj}{NewLine}{Exception}")
    .CreateLogger();

builder.Host.UseSerilog();

// ──────────────────────────────────────────────
// Services
// ──────────────────────────────────────────────
builder.Services.AddControllers()
    .AddJsonOptions(options =>
    {
        options.JsonSerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
        options.JsonSerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase;
        options.JsonSerializerOptions.DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull;
    });

// Swagger / OpenAPI
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(options =>
{
    options.SwaggerDoc("v1", new OpenApiInfo
    {
        Title = "AspNetCore AI Security API",
        Version = "v1",
        Description = "Enterprise-grade AI Security and Guardrails Platform. Protects against prompt injection, jailbreak attempts, data exfiltration, RAG poisoning, and more.",
        Contact = new OpenApiContact
        {
            Name = "AI Security Team",
            Email = "security@example.com"
        }
    });

    options.AddSecurityDefinition("Bearer", new OpenApiSecurityScheme
    {
        Description = "JWT Authorization header using the Bearer scheme.",
        Name = "Authorization",
        In = ParameterLocation.Header,
        Type = SecuritySchemeType.Http,
        Scheme = "bearer"
    });

    options.AddSecurityRequirement(new OpenApiSecurityRequirement
    {
        {
            new OpenApiSecurityScheme
            {
                Reference = new OpenApiReference
                {
                    Type = ReferenceType.SecurityScheme,
                    Id = "Bearer"
                }
            },
            Array.Empty<string>()
        }
    });

    var xmlFile = $"{Assembly.GetExecutingAssembly().GetName().Name}.xml";
    var xmlPath = Path.Combine(AppContext.BaseDirectory, xmlFile);
    if (File.Exists(xmlPath))
        options.IncludeXmlComments(xmlPath);
});

// Authentication & Authorization
builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = builder.Configuration["Jwt:Authority"] ?? "https://localhost:5001";
        options.Audience = builder.Configuration["Jwt:Audience"] ?? "ai-security-api";
        options.RequireHttpsMetadata = false; // Set to true in production
        options.TokenValidationParameters = new Microsoft.IdentityModel.Tokens.TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            RoleClaimType = System.Security.Claims.ClaimTypes.Role
        };
    });

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("SecurityAuditor", policy =>
        policy.RequireRole("Admin", "SecurityAuditor"));

    options.AddPolicy("SecurityViewer", policy =>
        policy.RequireRole("Admin", "SecurityAuditor", "Manager", "Analyst"));
});

// Database
builder.Services.AddDbContext<AiSecurityDbContext>(options =>
{
    var connectionString = builder.Configuration.GetConnectionString("DefaultConnection")
        ?? "Server=localhost,1433;Database=AiSecurityDb;User Id=sa;Password=YourStrong@Passw0rd;TrustServerCertificate=True;";
    options.UseSqlServer(connectionString, sqlOptions =>
    {
        sqlOptions.EnableRetryOnFailure(3);
        sqlOptions.CommandTimeout(30);
    });
});

// Redis (distributed caching)
builder.Services.AddStackExchangeRedisCache(options =>
{
    options.Configuration = builder.Configuration.GetConnectionString("Redis")
        ?? "localhost:6379";
    options.InstanceName = "AiSecurity";
});

// Domain Services
builder.Services.AddSingleton<PromptInjectionDetector>();
builder.Services.AddSingleton<PromptRiskAnalyzer>();
builder.Services.AddSingleton<RiskScoringService>();
builder.Services.AddSingleton<CostProtectionService.CostConfiguration>();

// Security Services
builder.Services.AddScoped<IPromptGuard, PromptGuard>();
builder.Services.AddScoped<IJailbreakDetector, JailbreakDetector>();
builder.Services.AddScoped<IToolGuard, ToolGuard>();
builder.Services.AddScoped<IOutputFilter, OutputFilter>();
builder.Services.AddScoped<IPiiDetector, PiiDetector>();
builder.Services.AddScoped<IAIAuthorizationService, AIAuthorizationService>();
builder.Services.AddScoped<ICostProtectionService, CostProtectionService>();
builder.Services.AddScoped<IRagProtectionService, RagProtectionService>();

// Infrastructure Services
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<IPromptTemplateRepository, PromptTemplateRepository>();
builder.Services.AddScoped<IUnitOfWork, UnitOfWork>();

// LLM Providers
builder.Services.AddScoped<ILlmProvider>(sp =>
{
    var config = sp.GetRequiredService<IConfiguration>();
    var apiKey = config["OpenAI:ApiKey"] ?? "";
    return new OpenAIProvider(apiKey);
});

// Conditionally register Azure OpenAI if configured
var azureEndpoint = builder.Configuration["AzureOpenAI:Endpoint"] ?? "";
var azureApiKey = builder.Configuration["AzureOpenAI:ApiKey"] ?? "";
if (!string.IsNullOrEmpty(azureEndpoint) && !string.IsNullOrEmpty(azureApiKey))
{
    var azureDeployment = builder.Configuration["AzureOpenAI:DeploymentName"] ?? "gpt-4o";
    builder.Services.AddScoped<ILlmProvider>(sp =>
        new AzureOpenAIProvider(azureEndpoint, azureApiKey, azureDeployment));
}

// Conditionally register Claude if configured
var claudeApiKey = builder.Configuration["Claude:ApiKey"] ?? "";
if (!string.IsNullOrEmpty(claudeApiKey))
{
    builder.Services.AddScoped<ILlmProvider>(sp => new ClaudeProvider(claudeApiKey));
}

// Conditionally register Gemini if configured
var geminiApiKey = builder.Configuration["Gemini:ApiKey"] ?? "";
if (!string.IsNullOrEmpty(geminiApiKey))
{
    builder.Services.AddScoped<ILlmProvider>(sp => new GeminiProvider(geminiApiKey));
}

// Always register Ollama (local)
builder.Services.AddScoped<ILlmProvider>(sp => new OllamaProvider());

// Health Checks
builder.Services.AddHealthChecks();

// OpenTelemetry
builder.Services.AddOpenTelemetry()
    .ConfigureResource(resource => resource
        .AddService("AspNetCoreAISecurity", serviceVersion: "1.0.0")
        .AddAttributes(new Dictionary<string, object>
        {
            ["environment"] = builder.Environment.EnvironmentName,
            ["deployment.region"] = Environment.GetEnvironmentVariable("REGION") ?? "local"
        }))
    .WithTracing(tracing => tracing
        .AddAspNetCoreInstrumentation()
        .AddConsoleExporter())
    .WithMetrics(metrics => metrics
        .AddAspNetCoreInstrumentation()                .AddMeter("Microsoft.AspNetCore.Hosting")
        .AddConsoleExporter());

// CORS
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader();
    });
});

// Rate limiting
builder.Services.AddSingleton<RateLimitMiddleware.RateLimitOptions>();

var app = builder.Build();

// ──────────────────────────────────────────────
// Middleware Pipeline
// ──────────────────────────────────────────────

app.UseSerilogRequestLogging();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(options =>
    {
        options.SwaggerEndpoint("/swagger/v1/swagger.json", "AI Security API v1");
        options.RoutePrefix = "swagger";
        options.DocumentTitle = "AI Security API Documentation";
    });
}

app.UseCors();

app.UseAuthentication();
app.UseAuthorization();

// Security middleware pipeline
app.UseMiddleware<PromptValidationMiddleware>();
app.UseMiddleware<PromptInjectionMiddleware>();
app.UseMiddleware<OutputValidationMiddleware>();
app.UseMiddleware<RateLimitMiddleware>();

app.MapControllers();
app.MapHealthChecks("/health");

// ──────────────────────────────────────────────
// Database Initialization
// ──────────────────────────────────────────────
using (var scope = app.Services.CreateScope())
{
    var db = scope.ServiceProvider.GetRequiredService<AiSecurityDbContext>();
    try
    {
        db.Database.EnsureCreated();
        Log.Information("Database initialized successfully");
    }
    catch (Exception ex)
    {
        Log.Warning(ex, "Database initialization failed (expected if SQL Server is not available)");
    }
}

Log.Information("AI Security Platform starting...");
app.Run();
