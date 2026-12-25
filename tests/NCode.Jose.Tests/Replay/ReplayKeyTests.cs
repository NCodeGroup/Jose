// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.Replay;

namespace NCode.Jose.Tests.Replay;

/// <summary>
/// Tests the <see cref="ReplayKey"/> class.
/// </summary>
public class ReplayKeyTests
{
    /// <summary>
    /// The thumbprint of the key that signed the proof in the tests.
    /// </summary>
    private const string Thumbprint = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

    /// <summary>
    /// The <c>jti</c> of the proof in the tests.
    /// </summary>
    private const string Jti = "e1j3V_bKic8-LAEB";

    #region Create Tests

    [Fact]
    public void Create_WhenCalled_ReturnsThePurposeAndTheHashOfTheLengthPrefixedParts()
    {
        var key = ReplayKey.Create("dpop", Thumbprint, Jti);

        // "dpop:" and the base64url SHA-256 of the length-prefixed Thumbprint and Jti, from Python's hashlib:
        // sha256(pack('>I', 43) + b'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs'
        //   + pack('>I', 16) + b'e1j3V_bKic8-LAEB').
        Assert.Equal("dpop:IG12KbflDRxz_2yXGxlLhbxPE3s9lXUKTR5-YejtAyQ", key);
    }

    [Fact]
    public void Create_WhenThePurposesDiffer_ReturnsKeysWithTheSameHash()
    {
        var jwt = ReplayKey.Create("jwt", Thumbprint, Jti);
        var dpop = ReplayKey.Create("dpop", Thumbprint, Jti);

        Assert.Equal("jwt:IG12KbflDRxz_2yXGxlLhbxPE3s9lXUKTR5-YejtAyQ", jwt);
        Assert.NotEqual(jwt, dpop);
    }

    [Fact]
    public void Create_WhenACharacterMovesBetweenTheParts_ReturnsAnotherKey()
    {
        var first = ReplayKey.Create("jwt", "ab", "c");
        var second = ReplayKey.Create("jwt", "a", "bc");

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void Create_WhenThePurposeIsEmpty_ThrowsForPurpose()
    {
        var exception = Assert.Throws<ArgumentException>(() =>
            ReplayKey.Create("", Thumbprint, Jti)
        );

        Assert.Equal("purpose", exception.ParamName);
    }

    [Fact]
    public void Create_WhenThePurposeIsNull_ThrowsForPurpose()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            ReplayKey.Create(null!, Thumbprint, Jti)
        );

        Assert.Equal("purpose", exception.ParamName);
    }

    [Fact]
    public void Create_WhenTheFirstPartIsNull_ThrowsForFirstPart()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            ReplayKey.Create("jwt", null!, Jti)
        );

        Assert.Equal("firstPart", exception.ParamName);
    }

    [Fact]
    public void Create_WhenTheSecondPartIsNull_ThrowsForSecondPart()
    {
        var exception = Assert.Throws<ArgumentNullException>(() =>
            ReplayKey.Create("jwt", Thumbprint, null!)
        );

        Assert.Equal("secondPart", exception.ParamName);
    }

    #endregion
}
