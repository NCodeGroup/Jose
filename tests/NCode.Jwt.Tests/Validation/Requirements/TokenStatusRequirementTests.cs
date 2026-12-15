// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Moq;
using NCode.Jose.StatusLists;
using NCode.Jwt.Validation;

namespace NCode.Jwt.Tests.Validation;

// See ADR-1651 decision 4.
public sealed class TokenStatusRequirementTests : IDisposable
{
    private static JwtValidationParameters CreateListParameters() =>
        new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] }.AddRequirement(
            new StatusListTokenRequirement()
        );

    private MockRepository MockRepository { get; } = new(MockBehavior.Strict);

    public void Dispose() => MockRepository.Verify();

    private IStatusListTokenResolver CreateResolver() =>
        MockRepository.Create<IStatusListTokenResolver>().Object;

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenCalled_KeepsTheResolverAndTheParametersAndTheDefaults()
    {
        var resolver = CreateResolver();
        var listParameters = CreateListParameters();

        var requirement = new TokenStatusRequirement(resolver, listParameters);

        Assert.Same(resolver, requirement.Resolver);
        Assert.Same(listParameters, requirement.StatusListTokenParameters);
        Assert.Equal([TokenStatuses.Valid], requirement.AcceptedStatuses);
        Assert.Equal(
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            requirement.MaxDecompressedSizeBytes
        );
    }

    [Fact]
    public void Constructor_WhenTheResolverIsNull_ThrowsArgumentNullException()
    {
        var listParameters = CreateListParameters();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new TokenStatusRequirement(null!, listParameters)
        );

        Assert.Equal("resolver", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        var resolver = CreateResolver();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new TokenStatusRequirement(resolver, null!)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheParametersLackTheProfile_ThrowsArgumentException()
    {
        var resolver = CreateResolver();
        var listParameters = new JwtValidationParameters { ValidSignatureAlgorithms = ["HS256"] };

        var exception = Assert.Throws<ArgumentException>(() =>
            new TokenStatusRequirement(resolver, listParameters)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheParametersCheckAStatusThemselves_ThrowsArgumentException()
    {
        var resolver = CreateResolver();
        var listParameters = CreateListParameters()
            .ValidateTokenStatus(resolver, CreateListParameters());

        var exception = Assert.Throws<ArgumentException>(() =>
            new TokenStatusRequirement(resolver, listParameters)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheParametersCheckAStatusThemselves_RefusesTheirStatusCheck()
    {
        var resolver = CreateResolver();
        var listParameters = CreateListParameters()
            .ValidateTokenStatus(resolver, CreateListParameters());

        var exception = Assert.Throws<ArgumentException>(() =>
            new TokenStatusRequirement(resolver, listParameters)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
        Assert.StartsWith(
            "The parameters of the status list token must not check a status themselves.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    [Fact]
    public void Constructor_WhenTheParametersLackTheProfileAndCheckAStatus_AsksForTheProfile()
    {
        var resolver = CreateResolver();
        var listParameters = new JwtValidationParameters
        {
            ValidSignatureAlgorithms = ["HS256"],
        }.ValidateTokenStatus(resolver, CreateListParameters());

        var exception = Assert.Throws<ArgumentException>(() =>
            new TokenStatusRequirement(resolver, listParameters)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
        Assert.StartsWith(
            "Apply ValidateStatusListToken to the parameters of the status list token.",
            exception.Message,
            StringComparison.Ordinal
        );
    }

    #endregion

    #region AcceptedStatuses Property Tests

    [Fact]
    public void AcceptedStatuses_WhenSet_CopiesItsSource()
    {
        var source = new List<byte> { TokenStatuses.Valid, TokenStatuses.Suspended };
        var requirement = new TokenStatusRequirement(CreateResolver(), CreateListParameters())
        {
            AcceptedStatuses = source,
        };

        source.Add(TokenStatuses.Invalid);

        Assert.Equal<byte>(
            [TokenStatuses.Valid, TokenStatuses.Suspended],
            requirement.AcceptedStatuses.Order()
        );
    }

    [Fact]
    public void AcceptedStatuses_WhenEmpty_ThrowsArgumentException()
    {
        var resolver = CreateResolver();
        var listParameters = CreateListParameters();

        var exception = Assert.Throws<ArgumentException>(() =>
            new TokenStatusRequirement(resolver, listParameters) { AcceptedStatuses = [] }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion

    #region MaxDecompressedSizeBytes Property Tests

    [Fact]
    public void MaxDecompressedSizeBytes_WhenOne_KeepsIt()
    {
        var requirement = new TokenStatusRequirement(CreateResolver(), CreateListParameters())
        {
            MaxDecompressedSizeBytes = 1,
        };

        Assert.Equal(1, requirement.MaxDecompressedSizeBytes);
    }

    [Fact]
    public void MaxDecompressedSizeBytes_WhenLessThanOne_ThrowsArgumentOutOfRangeException()
    {
        var resolver = CreateResolver();
        var listParameters = CreateListParameters();

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new TokenStatusRequirement(resolver, listParameters) { MaxDecompressedSizeBytes = 0 }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion

    #region ValidateTokenStatus Tests

    [Fact]
    public void ValidateTokenStatus_WhenCalled_AddsOneRequirementCarryingBothArguments()
    {
        var resolver = CreateResolver();
        var listParameters = CreateListParameters();
        var parameters = new JwtValidationParameters();

        parameters.ValidateTokenStatus(resolver, listParameters);

        var requirement = Assert.Single(parameters.Requirements.OfType<TokenStatusRequirement>());
        Assert.Same(resolver, requirement.Resolver);
        Assert.Same(listParameters, requirement.StatusListTokenParameters);
    }

    #endregion
}
