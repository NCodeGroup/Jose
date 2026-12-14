// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using Moq;
using NCode.Cose.Algorithms;
using NCode.Cwt.Validation;
using NCode.Jose.StatusLists;

namespace NCode.Cwt.Tests.Validation;

// See ADR-1651 and ADR-1666.
public sealed class CwtTokenStatusCheckTests : IDisposable
{
    private MockRepository MockRepository { get; } = new(MockBehavior.Strict);

    public void Dispose() => MockRepository.Verify();

    /// <summary>
    /// Creates a strict resolver mock without setups.
    /// </summary>
    /// <returns>The resolver.</returns>
    private IStatusListTokenResolver CreateResolver() =>
        MockRepository.Create<IStatusListTokenResolver>().Object;

    #region Constructor Tests

    [Fact]
    public void Constructor_WhenCalled_KeepsItsArguments()
    {
        var resolver = CreateResolver();
        var listParameters = StatusListTestTokens.ListParameters([]);

        var check = new CwtTokenStatusCheck(resolver, listParameters);

        Assert.Same(resolver, check.Resolver);
        Assert.Same(listParameters, check.StatusListTokenParameters);
    }

    [Fact]
    public void Constructor_WhenCalled_AcceptsOnlyTheValidStatus()
    {
        var check = new CwtTokenStatusCheck(
            CreateResolver(),
            StatusListTestTokens.ListParameters([])
        );

        Assert.Equal([TokenStatuses.Valid], check.AcceptedStatuses);
    }

    [Fact]
    public void Constructor_WhenCalled_LimitsTheListToTheDefaultSize()
    {
        var check = new CwtTokenStatusCheck(
            CreateResolver(),
            StatusListTestTokens.ListParameters([])
        );

        Assert.Equal(
            TokenStatusList.DefaultMaxDecompressedSizeBytes,
            check.MaxDecompressedSizeBytes
        );
    }

    [Fact]
    public void Constructor_WhenTheResolverIsNull_ThrowsArgumentNullException()
    {
        var listParameters = StatusListTestTokens.ListParameters([]);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtTokenStatusCheck(null!, listParameters)
        );

        Assert.Equal("resolver", exception.ParamName);
    }

    [Fact]
    public void Constructor_WhenTheParametersAreNull_ThrowsArgumentNullException()
    {
        var resolver = CreateResolver();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtTokenStatusCheck(resolver, null!)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("application/statuslist+jwt")]
    [InlineData("Application/StatusList+CWT")]
    public void Constructor_WhenTheParametersNameAnotherType_ThrowsArgumentException(
        string? tokenType
    )
    {
        var resolver = CreateResolver();
        var listParameters = StatusListTestTokens.ListParameters([], tokenType);

        var exception = Assert.Throws<ArgumentException>(() =>
            new CwtTokenStatusCheck(resolver, listParameters)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
        Assert.StartsWith(
            "The TokenType of the parameters of a status list token must be 'application/statuslist+cwt'.",
            exception.Message
        );
    }

    [Fact]
    public void Constructor_WhenTheParametersCheckAStatusThemselves_ThrowsArgumentException()
    {
        var resolver = CreateResolver();
        var nested = new CwtTokenStatusCheck(resolver, StatusListTestTokens.ListParameters([]));
        var listParameters = new CwtValidationParameters
        {
            ValidAlgorithms = [CoseAlgorithmIdentifiers.Es256],
            ValidIssuers = [StatusListTestTokens.ListIssuer],
            ValidationKeys = [],
            TokenType = StatusListToken.CwtMediaType,
            TokenStatusCheck = nested,
        };

        var exception = Assert.Throws<ArgumentException>(() =>
            new CwtTokenStatusCheck(resolver, listParameters)
        );

        Assert.Equal("statusListTokenParameters", exception.ParamName);
    }

    #endregion

    #region AcceptedStatuses Property Tests

    [Fact]
    public void AcceptedStatuses_WhenSet_CopiesItsSource()
    {
        var source = new List<byte> { TokenStatuses.Valid, TokenStatuses.Suspended };
        var check = new CwtTokenStatusCheck(
            CreateResolver(),
            StatusListTestTokens.ListParameters([])
        )
        {
            AcceptedStatuses = source,
        };

        source.Add(TokenStatuses.Invalid);

        Assert.Equal<byte>(
            [TokenStatuses.Valid, TokenStatuses.Suspended],
            check.AcceptedStatuses.Order()
        );
    }

    [Fact]
    public void AcceptedStatuses_WhenNull_ThrowsArgumentNullException()
    {
        var resolver = CreateResolver();
        var listParameters = StatusListTestTokens.ListParameters([]);

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new CwtTokenStatusCheck(resolver, listParameters) { AcceptedStatuses = null! }
        );

        Assert.Equal("value", exception.ParamName);
    }

    [Fact]
    public void AcceptedStatuses_WhenEmpty_ThrowsArgumentException()
    {
        var resolver = CreateResolver();
        var listParameters = StatusListTestTokens.ListParameters([]);

        var exception = Assert.Throws<ArgumentException>(() =>
            new CwtTokenStatusCheck(resolver, listParameters) { AcceptedStatuses = [] }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion

    #region MaxDecompressedSizeBytes Property Tests

    [Fact]
    public void MaxDecompressedSizeBytes_WhenOne_IsKept()
    {
        var check = new CwtTokenStatusCheck(
            CreateResolver(),
            StatusListTestTokens.ListParameters([])
        )
        {
            MaxDecompressedSizeBytes = 1,
        };

        Assert.Equal(1, check.MaxDecompressedSizeBytes);
    }

    [Fact]
    public void MaxDecompressedSizeBytes_WhenZero_ThrowsArgumentOutOfRangeException()
    {
        var resolver = CreateResolver();
        var listParameters = StatusListTestTokens.ListParameters([]);

        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new CwtTokenStatusCheck(resolver, listParameters) { MaxDecompressedSizeBytes = 0 }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion
}
