// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.StatusLists;

namespace NCode.Jose.Tests.StatusLists;

public class StatusListReferenceTests
{
    #region Constructor Tests

    [Fact]
    public void Constructor_WhenGivenAnIndexAndAUri_KeepsThem()
    {
        const long index = 1993;
        const string uri = "https://example.com/statuslists/1";

        var reference = new StatusListReference(index, uri);

        Assert.Equal(index, reference.Index);
        Assert.Equal(uri, reference.Uri);
    }

    [Fact]
    public void Constructor_WhenIndexIsNegative_Throws()
    {
        var exception = Assert.Throws<ArgumentOutOfRangeException>(() =>
            new StatusListReference(-1, "https://example.com/statuslists/1")
        );

        Assert.Equal("index", exception.ParamName);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Constructor_WhenUriIsNullOrEmpty_Throws(string? uri)
    {
        var exception = Assert.ThrowsAny<ArgumentException>(() => new StatusListReference(0, uri!));

        Assert.Equal("uri", exception.ParamName);
    }

    #endregion
}
