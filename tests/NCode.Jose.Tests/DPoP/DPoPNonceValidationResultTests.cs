// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.DPoP;

namespace NCode.Jose.Tests.DPoP;

/// <summary>
/// Tests the <see cref="DPoPNonceValidationResult"/> class.
/// </summary>
public class DPoPNonceValidationResultTests
{
    #region Success Tests

    [Fact]
    public void Success_WhenGivenANextNonce_IsValidAndKeepsIt()
    {
        var result = DPoPNonceValidationResult.Success("n-2");

        Assert.True(result.IsValid);
        Assert.Equal("n-2", result.NextNonce);
    }

    [Fact]
    public void Success_WhenGivenNoNextNonce_IsValidWithoutOne()
    {
        var result = DPoPNonceValidationResult.Success(null);

        Assert.True(result.IsValid);
        Assert.Null(result.NextNonce);
    }

    #endregion

    #region Fail Tests

    [Fact]
    public void Fail_WhenGivenANextNonce_IsInvalidAndKeepsIt()
    {
        var result = DPoPNonceValidationResult.Fail("n-1");

        Assert.False(result.IsValid);
        Assert.Equal("n-1", result.NextNonce);
    }

    [Fact]
    public void Fail_WhenTheNextNonceIsEmpty_Throws()
    {
        Assert.Throws<ArgumentException>(() => DPoPNonceValidationResult.Fail(""));
    }

    #endregion
}
