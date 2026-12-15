// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;

namespace NCode.Jose.Tests;

// The options copy the signatures when they are set (ADR-1686).
public sealed class JoseSigningOptionsTests
{
    #region Signatures Property Tests

    [Fact]
    public void Signatures_WhenSet_HoldsAnImmutableArray()
    {
        var options = new JoseSigningOptions { Signatures = [] };

        Assert.IsType<ImmutableArray<JoseSignatureOptions>>(options.Signatures);
    }

    [Fact]
    public void Signatures_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new JoseSigningOptions { Signatures = null! }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion
}
