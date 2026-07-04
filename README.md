<div align="center">

# 🛡️ AspNetCore AI Security Platform

**Enterprise-grade AI Security and Guardrails Platform for ASP.NET Core 9**

---

[![.NET 9](https://img.shields.io/badge/.NET-9.0-512BD4?style=flat-square&logo=dotnet)](https://dotnet.microsoft.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=flat-square)](LICENSE)
[![Tests](https://img.shields.io/badge/Tests-121%20passing-brightgreen?style=flat-square)](#-testing)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED?style=flat-square&logo=docker)](https://www.docker.com/)

**Crafted by [Dheer Gupta](https://dheergupta.in)** — Principal Security Architect & AI Engineer

---

</div>

A comprehensive security layer that sits between users and LLM providers (OpenAI, Claude, Gemini, Azure OpenAI, Ollama) to protect against prompt injection, jailbreak attempts, data exfiltration, RAG poisoning, and more.

## Architecture

```
User
  │
  ▼
Input Validation ────► Prompt Injection Filter ────► Prompt Risk Scoring
  │                                                        │
  ▼                                                        ▼
AI Authorization Layer ────► Tool Permission Engine ────► RAG Safety Validation
  │                                                            │
  ▼                                                            ▼
LLM Provider (OpenAI / Claude / Gemini / Ollama)
  │
  ▼
Response Validation ────► Output Sanitization ────► PII Detection
  │
  ▼
Client
```

## Threat Model

The platform protects against the following AI-specific threats:

| Threat | Description | Protection |
|--------|-------------|------------|
| **Prompt Injection** | Malicious prompts that attempt to override model behavior | PromptGuard with 25+ detection patterns |
| **Jailbreak Attempts** | DAN, roleplay, and multi-step attacks | 30+ jailbreak pattern signatures |
| **Data Exfiltration** | Attempts to extract sensitive data via LLM | Output filtering with content inspection |
| **Context Poisoning** | Malicious content in conversation context | RAG security validation |
| **RAG Poisoning** | Injection through retrieved documents | Document trust scoring |
| **Tool Abuse** | Unauthorized tool execution | Role-based tool permissions |
| **PII Leakage** | Sensitive data exposure in outputs | 20+ PII detection patterns |
| **Token/Cost Abuse** | Excessive usage to drive up costs | Cost budgeting and rate limiting |

## Features

### 🔒 Prompt Injection Protection
- 25+ regex-based injection detection patterns
- Risk scoring with configurable thresholds
- Support for system prompt extraction, instruction override, role escalation
- Entropy-based anomaly detection

### 🚫 Jailbreak Detection
- 30+ jailbreak pattern signatures
- DAN (Do Anything Now) detection
- Multi-step attack detection
- Confidence scoring with context analysis

### 🛡️ AI Authorization Layer
- Backend-enforced authorization (never delegated to AI)
- Role-based access control for AI operations
- Permission validation for all tool invocations

### 🔧 Tool Permission Engine
- 15+ pre-configured enterprise tools
- Role-to-tool permission mapping
- Ownership validation
- Audit logging for all tool executions

### 📚 RAG Security
- Document trust levels (Untrusted to Verified)
- Content sanitization for retrieved documents
- Malicious instruction injection detection
- Batch document validation

### 🔍 PII Protection
- 20+ PII detection patterns
- Support for emails, phones, credit cards, SSNs, API keys, JWT tokens
- Masking, redaction, and blocking actions
- Luhn validation for credit cards

### ⚡ Rate Limiting
- Per-user, per-model, per-tool, per-session, per-API key limits
- Configurable rate windows
- Detailed rate-limit responses with retry-after headers

### 💰 Cost Protection
- Daily and monthly budget tracking
- Per-user spending limits
- Suspicious usage detection
- Configurable model pricing

### 📊 Security Dashboard API
- Security overview metrics
- Threat detection trends
- Prompt injection statistics
- Jailbreak attempt tracking
- Tool access monitoring
- PII detection analytics
- Cost analytics by model
- Risk trends over time

### 📝 Audit Logging
- Comprehensive audit trails
- 90-day log retention
- Structured logging with Serilog
- Correlation IDs across all requests

### 📡 Observability
- OpenTelemetry integration
- Prometheus metrics export
- Jaeger distributed tracing
- Grafana dashboards
- Structured JSON logging

## Technology Stack

- **ASP.NET Core 9** — Modern web framework
- **Entity Framework Core** — Database ORM
- **SQL Server** — Primary data store
- **Redis** — Distributed caching
- **JWT Authentication** — Token-based auth
- **Serilog** — Structured logging
- **OpenTelemetry** — Observability
- **Swagger/OpenAPI** — API documentation
- **xUnit + Moq** — Testing
- **Docker** — Containerization
- **Clean Architecture** — Domain-Driven Design

## Project Structure

```
AspNetCoreAISecurity/
├── AspNetCoreAISecurity.Domain/       # Domain entities, enums, interfaces
├── AspNetCoreAISecurity.Application/  # Application logic (CQRS)
├── AspNetCoreAISecurity.Security/     # Security implementations
│   ├── PromptGuard/                   # Prompt injection detection
│   ├── JailbreakDetector/             # Jailbreak pattern detection
│   ├── ToolGuard/                     # Tool authorization engine
│   ├── OutputFilter/                  # Response sanitization
│   ├── PiiProtection/                 # PII detection and masking
│   ├── RagProtection/                 # RAG security validation
│   ├── RiskScoring/                   # Risk assessment
│   ├── CostProtection/               # Cost tracking and budgeting
│   └── Authorization/                 # AI authorization service
├── AspNetCoreAISecurity.Providers/    # LLM provider implementations
│   ├── OpenAI/                        # OpenAI integration
│   ├── AzureOpenAI/                   # Azure OpenAI integration
│   ├── Claude/                        # Anthropic Claude integration
│   ├── Gemini/                        # Google Gemini integration
│   └── Ollama/                        # Local Ollama integration
├── AspNetCoreAISecurity.Infrastructure/ # Persistence, middleware, services
│   ├── Persistence/                   # EF Core DbContext, Unit of Work
│   ├── Middleware/                    # Security middleware pipeline
│   └── Services/                      # Audit, template repository
├── AspNetCoreAISecurity.Api/         # API controllers, startup config
├── AspNetCoreAISecurity.Observability/ # OpenTelemetry, metrics
├── AspNetCoreAISecurity.Tests/       # Unit and integration tests
└── Docker configuration              # Dockerfile, docker-compose.yml
```

## API Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|:---:|
| POST | `/api/security/validate-prompt` | Validate a prompt for injection attacks | No |
| POST | `/api/security/evaluate-risk` | Comprehensive risk evaluation | No |
| POST | `/api/security/scan-response` | Scan and sanitize model response | No |
| POST | `/api/security/validate-rag` | Validate RAG document content | No |
| POST | `/api/security/check-tool-access` | Check tool authorization | No |
| POST | `/api/security/detect-pii` | Detect PII in content | No |
| POST | `/api/security/check-budget` | Check user budget limits | No |
| POST | `/api/ai/chat` | Secure AI chat with full security | Yes |
| POST | `/api/ai/execute-tool` | Execute authorized tool | Yes |
| POST | `/api/ai/provider/status` | Check LLM provider status | No |
| GET | `/api/security/incidents` | List security incidents | Yes* |
| GET | `/api/security/threats` | List threat detections | Yes* |
| GET | `/api/security/audit` | Get audit logs | Yes* |
| GET | `/api/security/costs` | Get cost analytics | Yes* |
| GET | `/api/security/dashboard` | Dashboard summary | Yes* |
| GET | `/api/dashboard/*` | Detailed dashboard data | Yes* |
| GET | `/health` | Health check endpoint | No |

*Requires `SecurityAuditor` or `SecurityViewer` role.

## Getting Started

### Prerequisites

- .NET 9 SDK
- Docker Desktop (for SQL Server, Redis)
- An LLM provider API key (optional for development)

### Quick Start (Development)

1. **Clone the repository**
   ```bash
   git clone https://github.com/dheergupta/AspNetCoreAISecurity.git
   cd AspNetCoreAISecurity
   ```

2. **Start infrastructure services**
   ```bash
   docker compose up -d sql-server redis
   ```

3. **Run the application**
   ```bash
   dotnet run --project AspNetCoreAISecurity.Api
   ```

4. **Access Swagger UI**
   ```
   http://localhost:5000/swagger
   ```

### Docker Deployment

```bash
# Start all services
docker compose up -d

# Services:
# - AI Security API: http://localhost:5000
# - SQL Server: localhost:1433
# - Redis: localhost:6379
# - Prometheus: http://localhost:9090
# - Grafana: http://localhost:3000 (admin/admin)
# - Jaeger: http://localhost:16686
```

### Configuration

Configure via `appsettings.json` or environment variables:

```json
{
  "ConnectionStrings": {
    "DefaultConnection": "Server=localhost,1433;Database=AiSecurityDb;User Id=sa;Password=YourStrong@Passw0rd;TrustServerCertificate=True;",
    "Redis": "localhost:6379"
  },
  "Jwt": {
    "Authority": "https://localhost:5001",
    "Audience": "ai-security-api"
  },
  "OpenAI": {
    "ApiKey": ""
  },
  "AzureOpenAI": {
    "Endpoint": "",
    "ApiKey": "",
    "DeploymentName": "gpt-4o"
  },
  "Claude": {
    "ApiKey": ""
  },
  "Gemini": {
    "ApiKey": ""
  }
}
```

## Security Middleware Pipeline

```
1. PromptValidationMiddleware  - Validates prompts for injections
2. PromptInjectionMiddleware   - Detects jailbreak attempts
3. OutputValidationMiddleware  - Sanitizes model responses
4. RateLimitMiddleware         - Enforces rate limits
```

## Testing

```bash
# Run all tests
dotnet test

# Run specific test categories
dotnet test --filter "FullyQualifiedName~Security"
dotnet test --filter "FullyQualifiedName~Providers"
```

### Test Coverage
- **121 Tests** — All passing ✓
- **Prompt Injection Detection** — 25+ test cases
- **Jailbreak Detection** — 15+ test cases
- **PII Detection** — 15+ test cases
- **Tool Authorization** — 15+ test cases
- **RAG Security** — 10+ test cases
- **Cost Protection** — 10+ test cases

## Compliance

The platform is designed to support:

- **SOC2** — Audit logging, access controls, incident management
- **GDPR** — PII detection, data retention policies
- **HIPAA-ready** — PHI detection, audit trails, access controls

---

<div align="center">

Built with ❤️ by **[Dheer Gupta](https://dheergupta.in)** | Principal Security Architect & AI Engineer

[GitHub](https://github.com/dheergupta) · [Website](https://dheergupta.in) · [LinkedIn](https://www.linkedin.com/in/dheergupta/)

---

</div>
