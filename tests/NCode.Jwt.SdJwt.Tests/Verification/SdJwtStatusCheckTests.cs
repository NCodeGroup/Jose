// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;
using NCode.Jwt.SdJwt.Verification;

namespace NCode.Jwt.SdJwt.Tests.Verification;

public sealed class SdJwtStatusCheckTests : BaseTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenTheResolverIsNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() => new SdJwtStatusCheck(null!));

        Assert.Equal("resolver", exception.ParamName);
    }

    [Fact]
    public void Constructor_WithAResolver_AcceptsValidAloneAndFailsClosed()
    {
        var resolver = CreateStrictMock<ISdJwtStatusResolver>();

        var check = new SdJwtStatusCheck(resolver.Object);

        Assert.Same(resolver.Object, check.Resolver);
        Assert.Equal(TokenStatuses.Valid, Assert.Single(check.AcceptedStatuses));
        Assert.False(check.AcceptUnavailableStatus);
    }

    #endregion

    #region AcceptedStatuses Tests

    [Fact]
    public void AcceptedStatuses_WhenEmpty_ThrowsArgumentException()
    {
        var resolver = CreateStrictMock<ISdJwtStatusResolver>();

        var exception = Assert.Throws<ArgumentException>(() =>
            new SdJwtStatusCheck(resolver.Object) { AcceptedStatuses = [] }
        );

        Assert.Equal("value", exception.ParamName);
    }

    [Fact]
    public void AcceptedStatuses_WhenNull_ThrowsArgumentNullException()
    {
        var resolver = CreateStrictMock<ISdJwtStatusResolver>();

        var exception = Assert.Throws<ArgumentNullException>(() =>
            new SdJwtStatusCheck(resolver.Object) { AcceptedStatuses = null! }
        );

        Assert.Equal("value", exception.ParamName);
    }

    [Fact]
    public void AcceptedStatuses_WhenSet_KeepsACopy()
    {
        var resolver = CreateStrictMock<ISdJwtStatusResolver>();
        var statuses = new List<byte> { TokenStatuses.Valid, TokenStatuses.Suspended };

        var check = new SdJwtStatusCheck(resolver.Object) { AcceptedStatuses = statuses };
        statuses.Clear();

        Assert.Equal(2, check.AcceptedStatuses.Count);
    }

    #endregion
}
