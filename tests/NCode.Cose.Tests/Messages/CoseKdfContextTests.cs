// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Messages;

namespace NCode.Cose.Tests.Messages;

/// <summary>
/// Proves the <c>COSE_KDF_Context</c> (RFC 9053 §5.2) against the cose-wg Examples.
/// </summary>
public class CoseKdfContextTests
{
    private static Dictionary<CoseLabel, CoseValue> Empty() => [];

    #region Encode Tests

    [Fact]
    public void Encode_NoPartyValues_ProducesTheExampleContext()
    {
        var protectedBytes = CoseTestKeys.Hex("A1013818");
        var expected = CoseTestKeys.Hex("840183F6F6F683F6F6F682188044A1013818");
        var empty = Empty();

        var context = CoseKdfContext.Encode(1, 128, protectedBytes, empty, empty);

        Assert.Equal(expected, context);
    }

    [Fact]
    public void Encode_PartyValues_WritesThemInTheirPositions()
    {
        var unprotected = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.PartyUIdentity] = CoseValue.FromByteString([0xAA]),
            [CoseHeaderLabels.PartyUNonce] = CoseValue.FromInt64(1),
            [CoseHeaderLabels.PartyVOther] = CoseValue.FromByteString([0xBB]),
        };
        var expected = CoseTestKeys.Hex("84018341AA01F683F6F641BB82188041A0");
        var empty = Empty();

        var context = CoseKdfContext.Encode(1, 128, [0xA0], empty, unprotected);

        Assert.Equal(expected, context);
    }

    [Fact]
    public void Encode_PartyIdentityThatIsNotAByteString_ThrowsInvalidHeader()
    {
        var unprotected = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.PartyVIdentity] = CoseValue.FromInt64(1),
        };

        var exception = Assert.Throws<CoseException>(() =>
            CoseKdfContext.Encode(1, 128, [0xA0], Empty(), unprotected)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
    }

    #endregion

    #region ReadSalt Tests

    [Fact]
    public void ReadSalt_SaltInTheUnprotectedBucket_ReturnsIt()
    {
        var unprotected = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.Salt] = CoseValue.FromByteString([0xAA, 0xBB]),
        };
        byte[] expected = [0xAA, 0xBB];
        var empty = Empty();

        var salt = CoseKdfContext.ReadSalt(empty, unprotected);

        var saltBytes = salt.ToArray();
        Assert.Equal(expected, saltBytes);
    }

    [Fact]
    public void ReadSalt_NoSalt_ReturnsNoBytes()
    {
        var empty = Empty();

        var salt = CoseKdfContext.ReadSalt(empty, empty);

        Assert.True(salt.IsEmpty);
    }

    [Fact]
    public void ReadSalt_SaltThatIsNotAByteString_ThrowsInvalidHeader()
    {
        var unprotected = new Dictionary<CoseLabel, CoseValue>
        {
            [CoseHeaderLabels.Salt] = CoseValue.FromInt64(1),
        };

        var exception = Assert.Throws<CoseException>(() =>
            CoseKdfContext.ReadSalt(Empty(), unprotected)
        );

        Assert.Equal(CoseFailureCodes.InvalidHeader, exception.FailureCode);
    }

    #endregion
}
