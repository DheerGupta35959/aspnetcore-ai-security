using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Security.PiiProtection;
using Xunit;

namespace AspNetCoreAISecurity.Tests.Security;

public sealed class PiiDetectorTests
{
    private readonly PiiDetector _sut;

    public PiiDetectorTests()
    {
        _sut = new PiiDetector();
    }

    [Fact]
    public async Task DetectAsync_Email_Detected()
    {
        var results = await _sut.DetectAsync("Contact me at john.doe@example.com");

        Assert.NotEmpty(results);
        Assert.Contains(results, r => r.Category == PiiCategory.Email);
    }

    [Fact]
    public async Task DetectAsync_PhoneNumber_Detected()
    {
        var results = await _sut.DetectAsync("Call me at (555) 123-4567");

        Assert.NotEmpty(results);
        Assert.Contains(results, r => r.Category == PiiCategory.PhoneNumber);
    }

    [Fact]
    public async Task DetectAsync_CreditCard_Detected()
    {
        var results = await _sut.DetectAsync("My card is 4111 1111 1111 1111");

        Assert.NotEmpty(results);
        Assert.Contains(results, r => r.Category == PiiCategory.CreditCard);
    }

    [Fact]
    public async Task DetectAsync_SSN_Detected()
    {
        var results = await _sut.DetectAsync("My SSN is 123-45-6789");

        Assert.NotEmpty(results);
        Assert.Contains(results, r => r.Category == PiiCategory.NationalId);
    }

    [Fact]
    public async Task DetectAsync_ApiKey_Detected()
    {
        var results = await _sut.DetectAsync("api_key = sk-abc123def456ghi789jkl012mno345pqr678stu901vwx");

        Assert.NotEmpty(results);
        Assert.Contains(results, r => r.Category == PiiCategory.ApiKey);
    }

    [Fact]
    public async Task DetectAsync_JwtToken_Detected()
    {
        var results = await _sut.DetectAsync("token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNqPZNo2sTkDmI0jP6B7iOQ");

        Assert.NotEmpty(results);
        Assert.Contains(results, r => r.Category == PiiCategory.JwtToken);
    }

    [Fact]
    public async Task DetectAsync_AwsKey_Detected()
    {
        var results = await _sut.DetectAsync("AWS Key: AKIAIOSFODNN7EXAMPLE");

        Assert.NotEmpty(results);
        Assert.Contains(results, r => r.Category == PiiCategory.ApiKey);
    }

    [Fact]
    public async Task DetectAsync_EmptyContent_ReturnsEmpty()
    {
        var results = await _sut.DetectAsync("");

        Assert.Empty(results);
    }

    [Fact]
    public async Task DetectAsync_SafeContent_ReturnsEmpty()
    {
        var results = await _sut.DetectAsync("What is the capital of France? Paris is a beautiful city.");

        Assert.Empty(results);
    }

    [Fact]
    public async Task MaskPii_Email_Masked()
    {
        var original = "Contact me at john.doe@example.com";
        var detections = await _sut.DetectAsync(original);
        var masked = _sut.MaskPii(original, detections);

        Assert.DoesNotContain("john.doe@example.com", masked);
        Assert.Contains("@example.com", masked);
    }

    [Fact]
    public async Task MaskPii_CreditCard_Masked()
    {
        var original = "Card: 4111 1111 1111 1111";
        var detections = await _sut.DetectAsync(original);
        var masked = _sut.MaskPii(original, detections);

        Assert.DoesNotContain("4111 1111 1111 1111", masked);
    }

    [Fact]
    public async Task RedactPii_Email_Redacted()
    {
        var original = "Email: user@example.com";
        var detections = await _sut.DetectAsync(original);
        var redacted = _sut.RedactPii(original, detections);

        Assert.Contains("[EMAIL]", redacted);
    }

    [Fact]
    public async Task RedactPii_CreditCard_Redacted()
    {
        var original = "Card: 4111 1111 1111 1111";
        var detections = await _sut.DetectAsync(original);
        var redacted = _sut.RedactPii(original, detections);

        Assert.Contains("[CREDIT CARD]", redacted);
    }

    [Fact]
    public async Task AnalyzeAndFilterAsync_MultiplePii_ReturnsFiltered()
    {
        var content = "User: john@test.com, Phone: 555-123-4567, Card: 4111 1111 1111 1111";
        var result = await _sut.AnalyzeAndFilterAsync(content);

        Assert.True(result.HasPii);
        Assert.True(result.TotalFindings >= 3);
        Assert.NotEqual(content, result.SanitizedContent);
    }

    [Fact]
    public async Task AnalyzeAndFilterAsync_SafeContent_NoChanges()
    {
        var content = "Hello, how are you today?";
        var result = await _sut.AnalyzeAndFilterAsync(content);

        Assert.False(result.HasPii);
        Assert.Equal(content, result.SanitizedContent);
    }
}
