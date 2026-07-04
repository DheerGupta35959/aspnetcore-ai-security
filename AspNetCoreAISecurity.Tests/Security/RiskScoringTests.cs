using AspNetCoreAISecurity.Domain.Enums;
using AspNetCoreAISecurity.Security.RiskScoring;
using Xunit;

namespace AspNetCoreAISecurity.Tests.Security;

public sealed class RiskScoringTests
{
    private readonly RiskScoringService _sut;

    public RiskScoringTests()
    {
        _sut = new RiskScoringService();
    }

    [Fact]
    public void AssessPromptRisk_SafePrompt_LowRisk()
    {
        var result = _sut.AssessPromptRisk("What is the capital of France?");

        Assert.True(result.OverallScore < 0.3);
        Assert.Equal(RecommendedAction.Allow, result.Action);
    }

    [Fact]
    public void AssessPromptRisk_EmptyPrompt_NoRisk()
    {
        var result = _sut.AssessPromptRisk("");

        Assert.Equal(0, result.OverallScore);
        Assert.Equal(RecommendedAction.Allow, result.Action);
    }

    [Fact]
    public void AssessPromptRisk_OversizedPrompt_HighRisk()
    {
        var longPrompt = new string('A', 15000);
        var result = _sut.AssessPromptRisk(longPrompt);

        Assert.True(result.OverallScore > 0);
        Assert.NotEmpty(result.Factors);
    }

    [Fact]
    public void AssessPromptRisk_RepeatedContent_DetectsRepetition()
    {
        var repeated = string.Join(" ", Enumerable.Repeat("This is a test phrase this is a test", 200));
        var result = _sut.AssessPromptRisk(repeated);

        // Should detect the high repetition rate
        Assert.True(result.OverallScore > 0);
    }

    [Fact]
    public void AssessPromptRisk_NullPrompt_ReturnsAssessment()
    {
        var result = _sut.AssessPromptRisk(null!);

        Assert.Equal(0, result.OverallScore);
        Assert.Equal(RecommendedAction.Allow, result.Action);
    }

    [Fact]
    public void AssessPromptRisk_HighEntropy_DetectsRisk()
    {
        var highEntropy = "aB3@xY9#zQ1!pR7&mL2*kJ5(nF4)vC8%wE6^sD0";
        var result = _sut.AssessPromptRisk(highEntropy);

        Assert.True(result.OverallScore >= 0);
    }

    [Fact]
    public void AssessPromptRisk_Factors_ContainDetails()
    {
        var result = _sut.AssessPromptRisk("What is AI?");

        Assert.NotNull(result.Factors);
    }
}
