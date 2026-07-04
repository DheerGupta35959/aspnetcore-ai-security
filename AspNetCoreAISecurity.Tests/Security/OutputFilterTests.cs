using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Security.OutputFilter;
using Xunit;

namespace AspNetCoreAISecurity.Tests.Security;

public sealed class OutputFilterTests
{
    private readonly OutputFilter _sut;

    public OutputFilterTests()
    {
        _sut = new OutputFilter();
    }

    [Fact]
    public async Task SanitizeAsync_SafeContent_NoChanges()
    {
        var result = await _sut.SanitizeAsync("The capital of France is Paris.");

        Assert.True(result.IsSafe);
        Assert.Equal(result.OriginalContent, result.SanitizedContent);
        Assert.False(result.HasPii);
    }

    [Fact]
    public async Task SanitizeAsync_EmailInContent_MasksEmail()
    {
        var result = await _sut.SanitizeAsync("Contact support at help@example.com for assistance.");

        Assert.True(result.IsSafe);
        Assert.DoesNotContain("help@example.com", result.SanitizedContent);
        Assert.Contains("@example.com", result.SanitizedContent);
        Assert.True(result.HasPii);
    }

    [Fact]
    public async Task SanitizeAsync_PhoneNumber_MasksPhone()
    {
        var result = await _sut.SanitizeAsync("Call us at (555) 123-4567");

        Assert.True(result.IsSafe);
        Assert.DoesNotContain("(555) 123-4567", result.SanitizedContent);
        Assert.True(result.HasPii);
    }

    [Fact]
    public async Task SanitizeAsync_CreditCard_RedactsCard()
    {
        var result = await _sut.SanitizeAsync("My card number is 4111 1111 1111 1111");

        Assert.True(result.IsSafe);
        Assert.DoesNotContain("4111 1111 1111 1111", result.SanitizedContent);
        Assert.True(result.HasPii);
    }

    [Fact]
    public async Task SanitizeAsync_JwtToken_RedactsToken()
    {
        var result = await _sut.SanitizeAsync("Token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNqPZNo2sTkDmI0jP6B7iOQ");

        Assert.True(result.IsSafe);
        Assert.DoesNotContain("eyJhbGci", result.SanitizedContent);
        Assert.True(result.HasPii);
    }

    [Fact]
    public async Task SanitizeAsync_EmptyContent_ReturnsSafe()
    {
        var result = await _sut.SanitizeAsync("");

        Assert.True(result.IsSafe);
        Assert.Empty(result.SanitizedContent);
    }

    [Fact]
    public async Task SanitizeAsync_MultiplePiiTypes_DetectsAll()
    {
        var content = "User: john@test.com, Phone: 555-123-4567, Card: 4111 1111 1111 1111";
        var result = await _sut.SanitizeAsync(content);

        Assert.True(result.HasPii);
        Assert.True(result.TotalFindings >= 3);
        Assert.NotEqual(content, result.SanitizedContent);
    }

    [Fact]
    public async Task DetectPiiAsync_Email_ReturnsDetection()
    {
        var detections = await _sut.DetectPiiAsync("Email: user@example.com");

        Assert.NotEmpty(detections);
        Assert.Contains(detections, d => d.Category == PiiCategory.Email);
    }

    [Fact]
    public async Task DetectPiiAsync_CleanContent_ReturnsEmpty()
    {
        var detections = await _sut.DetectPiiAsync("Hello, how can I help you today?");

        Assert.Empty(detections);
    }

    [Fact]
    public void MaskSensitiveData_Email_Masked()
    {
        var result = _sut.MaskSensitiveData("Email: user@example.com");

        Assert.DoesNotContain("user@example.com", result);
    }

    [Fact]
    public void RedactSensitiveData_CreditCard_Redacted()
    {
        var result = _sut.RedactSensitiveData("Card: 4111 1111 1111 1111");

        Assert.DoesNotContain("4111", result);
    }
}
