// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Jose.DPoP;

namespace NCode.Jose.Tests.DPoP;

/// <summary>
/// Tests the <see cref="DPoPReplayKey"/> class.
/// </summary>
public class DPoPReplayKeyTests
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
        var key = DPoPReplayKey.Create(Thumbprint, Jti);

        // "dpop:" and the base64url SHA-256 of the length-prefixed Thumbprint and Jti, from Python's hashlib:
        // sha256(pack('>I', 43) + b'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs'
        //   + pack('>I', 16) + b'e1j3V_bKic8-LAEB').
        Assert.Equal("dpop:IG12KbflDRxz_2yXGxlLhbxPE3s9lXUKTR5-YejtAyQ", key);
    }

    [Fact]
    public void Create_WhenACharacterMovesBetweenTheParts_ReturnsAnotherKey()
    {
        var first = DPoPReplayKey.Create("ab", "c");
        var second = DPoPReplayKey.Create("a", "bc");

        Assert.NotEqual(first, second);
    }

    [Fact]
    public void Create_WhenTheThumbprintsDiffer_ReturnsAnotherKey()
    {
        var first = DPoPReplayKey.Create(Thumbprint, Jti);
        var second = DPoPReplayKey.Create("other-thumbprint", Jti);

        Assert.NotEqual(first, second);
    }

    #endregion

    #region GetExpiresAt Tests

    [Fact]
    public void GetExpiresAt_WhenTheSumIsInRange_ReturnsIssuedAtPlusLifetime()
    {
        var issuedAt = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        var expiresAt = DPoPReplayKey.GetExpiresAt(issuedAt, TimeSpan.FromMinutes(1));

        Assert.Equal(issuedAt.AddMinutes(1), expiresAt);
    }

    [Fact]
    public void GetExpiresAt_WhenTheSumPassesMaxValue_ReturnsMaxValue()
    {
        var issuedAt = new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero);

        var expiresAt = DPoPReplayKey.GetExpiresAt(issuedAt, TimeSpan.MaxValue);

        Assert.Equal(DateTimeOffset.MaxValue, expiresAt);
    }

    #endregion
}
