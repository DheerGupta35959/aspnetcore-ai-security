FROM mcr.microsoft.com/dotnet/aspnet:9.0 AS base
WORKDIR /app
EXPOSE 80
EXPOSE 443

FROM mcr.microsoft.com/dotnet/sdk:9.0 AS build
WORKDIR /src

# Copy project files
COPY ["AspNetCoreAISecurity.Api/AspNetCoreAISecurity.Api.csproj", "AspNetCoreAISecurity.Api/"]
COPY ["AspNetCoreAISecurity.Domain/AspNetCoreAISecurity.Domain.csproj", "AspNetCoreAISecurity.Domain/"]
COPY ["AspNetCoreAISecurity.Application/AspNetCoreAISecurity.Application.csproj", "AspNetCoreAISecurity.Application/"]
COPY ["AspNetCoreAISecurity.Infrastructure/AspNetCoreAISecurity.Infrastructure.csproj", "AspNetCoreAISecurity.Infrastructure/"]
COPY ["AspNetCoreAISecurity.Security/AspNetCoreAISecurity.Security.csproj", "AspNetCoreAISecurity.Security/"]
COPY ["AspNetCoreAISecurity.Providers/AspNetCoreAISecurity.Providers.csproj", "AspNetCoreAISecurity.Providers/"]
COPY ["AspNetCoreAISecurity.Observability/AspNetCoreAISecurity.Observability.csproj", "AspNetCoreAISecurity.Observability/"]

# Restore dependencies
RUN dotnet restore "AspNetCoreAISecurity.Api/AspNetCoreAISecurity.Api.csproj"

# Copy all source files
COPY . .

# Build and publish
WORKDIR "/src/AspNetCoreAISecurity.Api"
RUN dotnet build "AspNetCoreAISecurity.Api.csproj" -c Release -o /app/build
RUN dotnet publish "AspNetCoreAISecurity.Api.csproj" -c Release -o /app/publish

FROM base AS final
WORKDIR /app
COPY --from=build /app/publish .

# Create logs directory
RUN mkdir -p /app/logs

ENV ASPNETCORE_URLS=http://+:80
ENV ASPNETCORE_ENVIRONMENT=Production

ENTRYPOINT ["dotnet", "AspNetCoreAISecurity.Api.dll"]
