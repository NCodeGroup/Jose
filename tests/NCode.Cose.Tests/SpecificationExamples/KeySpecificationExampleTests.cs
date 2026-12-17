// Copyright © NCode Group
// SPDX-License-Identifier: Apache-2.0

using NCode.Cose.Algorithms;

namespace NCode.Cose.Tests.SpecificationExamples;

/// <summary>
/// Proves <c>COSE_Key</c> and <c>COSE_KeySet</c> reading against the keys RFC 9052 Appendix C.7 and RFC 8392 Appendix
/// A.2 publish: the public key set reads as the keys that verify RFC 9052 Appendix C.1.2, a key that carries private
/// key material is refused, since the converter reads public keys alone (ADR-1409 decision 9), and a key whose
/// algorithm the package doesn't implement is refused as unsupported.
/// </summary>
public sealed class KeySpecificationExampleTests
{
    #region ReadPublicKeySet Tests

    [Fact]
    public async Task ReadPublicKeySet_PublicKeySetExample_ReadsEachKeyWithItsKeyId()
    {
        await using var host = new CoseTestHost();

        var keys = host.KeyConverter.ReadPublicKeySet(
            CoseTestKeys.Hex(CoseVectors.Rfc9052C71PublicKeySet)
        );

        Assert.Equal(
            [
                "meriadoc.brandybuck@buckland.example",
                "11",
                "bilbo.baggins@hobbiton.example",
                "peregrin.took@tuckborough.example",
            ],
            keys.Select(key => key.KeyId)
        );
    }

    [Theory]
    [InlineData("11", CoseAlgorithmIdentifiers.Es256)]
    [InlineData("bilbo.baggins@hobbiton.example", CoseAlgorithmIdentifiers.Es512)]
    public async Task ReadPublicKeySet_PublicKeySetExample_ReadsKeysThatVerifyTheMultipleSignersExample(
        string keyId,
        int algorithm
    )
    {
        await using var host = new CoseTestHost();
        var keys = host.KeyConverter.ReadPublicKeySet(
            CoseTestKeys.Hex(CoseVectors.Rfc9052C71PublicKeySet)
        );
        var parameters = new CoseVerificationParameters
        {
            ValidAlgorithms = [algorithm],
            Keys = [Assert.Single(keys, key => key.KeyId == keyId)],
        };

        var verified = host.Serializer.Verify(
            CoseTestKeys.Hex(CoseVectors.Rfc9052C12MultipleSigners),
            parameters
        );

        Assert.Equal(algorithm, verified.Algorithm.Identifier);
    }

    [Fact]
    public async Task ReadPublicKeySet_PrivateKeySetExample_ThrowsInvalidKey()
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            host.KeyConverter.ReadPublicKeySet(
                CoseTestKeys.Hex(CoseVectors.Rfc9052C72PrivateKeySet)
            )
        );

        Assert.Equal(CoseFailureCodes.InvalidKey, exception.FailureCode);
    }

    #endregion

    #region ReadPublicKey Tests

    [Theory]
    [InlineData(CoseVectors.Rfc8392A21Key, CoseFailureCodes.UnsupportedAlgorithm)]
    [InlineData(CoseVectors.Rfc8392A22Key, CoseFailureCodes.UnsupportedAlgorithm)]
    [InlineData(CoseVectors.Rfc8392A23Key, CoseFailureCodes.InvalidKey)]
    public async Task ReadPublicKey_KeyExample_ThrowsItsFailureCode(string key, string failureCode)
    {
        await using var host = new CoseTestHost();

        var exception = Assert.Throws<CoseException>(() =>
            host.KeyConverter.ReadPublicKey(CoseTestKeys.Hex(key))
        );

        Assert.Equal(failureCode, exception.FailureCode);
    }

    #endregion
}
