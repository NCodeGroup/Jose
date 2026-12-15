// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using System.Collections.Immutable;

namespace NCode.Jose.Tests;

// The parameters copy the signatures when they are set (ADR-1686).
public sealed class JoseSigningParametersTests
{
    #region Signatures Property Tests

    [Fact]
    public void Signatures_WhenSet_HoldsAnImmutableArray()
    {
        var parameters = new JoseSigningParameters { Signatures = [] };

        Assert.IsType<ImmutableArray<JoseSignatureParameters>>(parameters.Signatures);
    }

    [Fact]
    public void Signatures_WhenNull_ThrowsArgumentNullException()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            new JoseSigningParameters { Signatures = null! }
        );

        Assert.Equal("value", exception.ParamName);
    }

    #endregion
}
